import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import urllib.error
import urllib.request
from http.client import IncompleteRead
from urllib.parse import unquote, urljoin, urlparse, urlsplit, urlunsplit

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from audits.models import AuditScope, ScanJob
from findings.models import Finding, Vulnerability
from web_security.models import WebAssessment
from web_security.public_info import _network_error_detail, _redirect_is_in_scope
from .homepage_review import review_contact_form_abuse, review_homepage_html, review_requested_zap_alerts
from .nmap_parser import parse_nmap_xml
from .normalizer import normalize_nmap_xml


CHECKLIST_RULE_IDS = (
    'INJ-01', 'INJ-02', 'INJ-03', 'INJ-04',
    'XSS-01', 'XSS-02', 'XSS-03',
    'AUTH-01', 'AUTH-02', 'AUTH-03',
    'AUTHZ-01', 'AUTHZ-02', 'AUTHZ-03',
    'SESS-01', 'SESS-02', 'SESS-03',
    'HDR-01', 'HDR-02', 'HDR-03', 'HDR-04', 'HDR-05',
    'TLS-01', 'TLS-02', 'TLS-03', 'TLS-04',
    'FILE-01', 'FILE-02', 'FILE-03', 'FILE-04',
    'SRV-01', 'SRV-02', 'SRV-03',
    'INFO-01', 'INFO-02', 'INFO-03',
    'API-01', 'API-02', 'API-03', 'API-04',
    'CFG-01', 'CFG-02', 'CFG-03', 'CFG-04',
    'CVE-01', 'CVE-02', 'CVE-03',
    'SSRF-01',
)

NOT_TESTED_REASONS = {
    'INJ-01': 'No input routes were explored, and this safe review does not send exploit payloads.',
    'INJ-02': 'No input routes or database operations were exercised; NoSQL payloads were not sent.',
    'INJ-03': 'No command-execution inputs were identified or tested; OS command payloads were not sent.',
    'INJ-04': 'No LDAP-backed inputs were identified or tested; LDAP payloads were not sent.',
    'XSS-01': 'No query parameters or form inputs were submitted with script payloads.',
    'XSS-02': 'No content was submitted or stored; stored-XSS testing requires an authorized test account.',
    'XSS-03': 'Client-side application flows were not executed or inspected for DOM sinks.',
    'AUTH-01': 'No login flow or authentication policy was inspected, and no credentials were provided.',
    'AUTH-02': 'No default-credential attempts were made.',
    'AUTH-03': 'No authenticated and unauthenticated route comparisons were performed.',
    'AUTHZ-01': 'No user roles or object-level routes were supplied for an authorization comparison.',
    'AUTHZ-02': 'Privilege testing requires separate authorized accounts and role-specific access.',
    'AUTHZ-03': 'Only the public homepage was requested; protected routes and roles were not tested.',
    'SESS-01': 'No login flow was used, so session IDs could not be compared before and after authentication.',
    'SESS-02': 'No cookies were set by the checked response, so cookie attributes could not be assessed.',
    'SESS-03': 'Session expiry requires an authenticated session and a timed recheck; neither was configured.',
    'HDR-01': 'The response was not an eligible HTML page body, so its enforced CSP could not be assessed.',
    'HDR-02': 'The requested URL used HTTP, so HSTS on an HTTPS response was not assessed.',
    'HDR-03': 'The response was a redirect or non-HTML response, so framing protection was not assessed.',
    'HDR-04': 'No response header evidence was available for this rule.',
    'HDR-05': 'The response was not an eligible HTML homepage response.',
    'TLS-01': 'This HTTP check did not inspect certificate validity dates.',
    'TLS-02': 'This HTTP check did not negotiate or enumerate TLS protocol versions.',
    'TLS-03': 'This HTTP check did not enumerate TLS cipher suites.',
    'TLS-04': 'No homepage response was received to verify the transport scheme.',
    'FILE-01': 'No file or download routes were discovered, and traversal paths were not requested.',
    'FILE-02': 'No file-reading routes were identified; local file inclusion payloads were not sent.',
    'FILE-03': 'No file-loading routes were identified; remote inclusion payloads were not sent.',
    'FILE-04': 'No upload form was submitted; upload handling requires an approved test file and route.',
    'SRV-01': 'Only the homepage was requested; directory paths were not enumerated.',
    'SRV-02': 'Only the homepage was requested; administrative paths were not enumerated.',
    'SRV-03': 'Only the homepage was requested; default and diagnostic paths were not enumerated.',
    'INFO-01': 'No source files or source maps were requested or reviewed.',
    'INFO-02': 'No malformed requests were sent to trigger application errors or stack traces.',
    'INFO-03': 'No configuration or secrets-related paths were requested.',
    'API-01': 'No API routes or credentials were supplied for authentication checks.',
    'API-02': 'No API response schemas or authenticated data responses were reviewed.',
    'API-03': 'BOLA testing requires authorized test identities and object-specific API routes.',
    'API-04': 'A single homepage request cannot establish rate-limit or bot-control behavior.',
    'CFG-01': 'No Vite development client reference was found; server debug settings were not inspected.',
    'CFG-02': 'No cross-origin request was made to assess CORS policy.',
    'CFG-03': 'HTTP methods were not enumerated with OPTIONS or method-specific probes.',
    'CFG-04': 'Private-cache behavior requires a signed-in response, and no credentials were provided.',
    'CVE-01': 'No dependency inventory or component manifest was supplied for CVE matching.',
    'CVE-02': 'Dependency versions were not inventoried or compared with current advisories.',
    'CVE-03': 'Server software versions were not reliably fingerprinted from the homepage response.',
    'SSRF-01': 'No server-side URL-fetching route or source code was provided for SSRF review.',
}


def _get_free_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as proxy_socket:
        proxy_socket.bind(('127.0.0.1', 0))
        return proxy_socket.getsockname()[1]


def _scope_target(address):
    value = address.address.strip()
    if address.address_type in ('URL', 'DOMAIN'):
        parsed = urlparse(value if '://' in value else f'//{value}')
        value = parsed.hostname or value
    if address.address_type == 'IPV4':
        ipaddress.IPv4Address(value)
    elif address.address_type == 'IPV6':
        ipaddress.IPv6Address(value)
    return value


def execute_nmap_for_job(scan_job):
    nmap_path = shutil.which('nmap')
    if not nmap_path:
        for candidate in (
            os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)') + r'\Nmap\nmap.exe',
            os.environ.get('ProgramFiles', r'C:\Program Files') + r'\Nmap\nmap.exe',
        ):
            if os.path.isfile(candidate):
                nmap_path = candidate
                break
    if not nmap_path:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {
            **scan_job.configuration,
            'error': 'Nmap is not installed on the control plane.',
        }
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    scopes = AuditScope.objects.filter(
        audit=scan_job.audit,
        included=True,
    ).select_related('asset').prefetch_related('asset__addresses')

    targets = []
    for scope in scopes:
        for address in scope.asset.addresses.all():
            if address.address_type not in ('IPV4', 'IPV6', 'HOSTNAME', 'DOMAIN', 'URL'):
                continue
            try:
                target = _scope_target(address)
            except ValueError:
                continue
            if target and target not in targets:
                targets.append(target)

    if not targets:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {
            **scan_job.configuration,
            'error': 'No valid asset addresses are included in the audit scope.',
        }
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    ports = str(scan_job.configuration.get('ports', '1-1024'))
    if not ports or any(character.isspace() for character in ports) or not all(
        character.isdigit() or character in ',-' for character in ports
    ):
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {
            **scan_job.configuration,
            'error': 'Invalid port configuration. Use digits, commas and ranges only.',
        }
        scan_job.save(update_fields=['status', 'configuration'])
        return 0
    command = [nmap_path, '-sT', '-T4', '-p', ports, '-oX', '-', *targets]

    scan_job.status = ScanJob.Status.RUNNING
    scan_job.save(update_fields=['status'])

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except subprocess.TimeoutExpired:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {
            **scan_job.configuration,
            'error': 'Nmap scan exceeded the 5-minute execution limit.',
        }
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    if completed.returncode != 0:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {
            **scan_job.configuration,
            'error': (completed.stderr or 'Nmap execution failed.').strip(),
        }
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    hosts = parse_nmap_xml(completed.stdout)
    normalized = normalize_nmap_xml(hosts)

    with transaction.atomic():
        vulnerability, _ = Vulnerability.objects.get_or_create(
            cve='',
            cwe='',
            title='Open network service',
            defaults={
                'description': 'A listening network service was detected within an authorized audit scope.',
            },
        )

        asset_by_address = {}
        for scope in scopes:
            for address in scope.asset.addresses.all():
                try:
                    asset_by_address[_scope_target(address)] = scope.asset
                except ValueError:
                    continue

        finding_count = 0
        for normalized_finding in normalized:
            evidence = normalized_finding.evidence
            asset = asset_by_address.get(evidence.get('address'))
            if not asset:
                continue
            Finding.objects.create(
                tenant=scan_job.tenant,
                asset=asset,
                vulnerability=vulnerability,
                title=normalized_finding.title,
                description=normalized_finding.description,
                severity=normalized_finding.severity,
                normalized_data=evidence,
            )
            finding_count += 1

        scan_job.status = ScanJob.Status.COMPLETED
        scan_job.configuration = {
            **scan_job.configuration,
            'targets': targets,
            'findings_created': finding_count,
        }
        scan_job.save(update_fields=['status', 'configuration'])

    return finding_count


def _find_trivy():
    candidates = [
        shutil.which('trivy'),
        os.path.expandvars(r'%LOCALAPPDATA%\Microsoft\WinGet\Packages\AquaSecurity.Trivy_Microsoft.Winget.Source_8wekyb3d8bbwe\trivy.exe'),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def execute_trivy_for_job(scan_job):
    trivy_path = _find_trivy()
    if not trivy_path:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {**scan_job.configuration, 'error': 'Trivy is not installed.'}
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    scan_root = str(getattr(settings, 'TRIVY_SCAN_ROOT', '')).strip()
    relative_target = str(scan_job.configuration.get('target', '.')).strip()
    root = os.path.realpath(scan_root) if scan_root else ''
    target = os.path.realpath(os.path.join(root, relative_target)) if root and not os.path.isabs(relative_target) else ''
    try:
        target_is_contained = bool(root and target and os.path.commonpath([root, target]) == root)
    except ValueError:
        target_is_contained = False
    if not target_is_contained or not os.path.isdir(target):
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {
            **scan_job.configuration,
            'error': 'The Trivy target must be an existing directory inside the configured TRIVY_SCAN_ROOT.',
        }
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    scan_job.status = ScanJob.Status.RUNNING
    scan_job.save(update_fields=['status'])
    try:
        completed = subprocess.run(
            [trivy_path, 'fs', '--quiet', '--format', 'json', '--severity', 'UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL', target],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except subprocess.TimeoutExpired:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {**scan_job.configuration, 'error': 'Trivy scan exceeded the 5-minute execution limit.'}
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    if completed.returncode not in (0, 5):
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {**scan_job.configuration, 'error': (completed.stderr or 'Trivy execution failed.').strip()}
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError:
        scan_job.status = ScanJob.Status.FAILED
        scan_job.configuration = {**scan_job.configuration, 'error': 'Trivy returned invalid JSON.'}
        scan_job.save(update_fields=['status', 'configuration'])
        return 0

    finding_count = 0
    with transaction.atomic():
        for result in report.get('Results') or []:
            target_name = result.get('Target', target)
            for vulnerability in result.get('Vulnerabilities') or []:
                cve = str(vulnerability.get('VulnerabilityID', '')).strip()
                title = str(vulnerability.get('Title') or cve or 'Dependency vulnerability').strip()
                severity = str(vulnerability.get('Severity', 'MEDIUM')).upper()
                if severity not in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
                    severity = 'MEDIUM'
                vulnerable_asset = None
                scopes = AuditScope.objects.filter(audit=scan_job.audit, included=True).select_related('asset')
                vulnerable_asset = scopes.first().asset if scopes.exists() else None
                if not vulnerable_asset:
                    continue
                vulnerability_record, _ = Vulnerability.objects.get_or_create(
                    cve=cve,
                    cwe='',
                    title=title,
                    defaults={'description': str(vulnerability.get('Description', '')).strip()},
                )
                Finding.objects.create(
                    tenant=scan_job.tenant,
                    asset=vulnerable_asset,
                    title=f'{cve}: {title}' if cve else title,
                    description=str(vulnerability.get('Description', '')).strip(),
                    severity=severity,
                    vulnerability=vulnerability_record,
                    normalized_data={
                        'target': target_name,
                        'scanner': 'TRIVY',
                        'cve': cve,
                        'package': vulnerability.get('PkgName'),
                        'installed_version': vulnerability.get('InstalledVersion'),
                        'fixed_version': vulnerability.get('FixedVersion'),
                    },
                )
                finding_count += 1

        scan_job.status = ScanJob.Status.COMPLETED
        scan_job.configuration = {**scan_job.configuration, 'findings_created': finding_count}
        scan_job.save(update_fields=['status', 'configuration'])
    return finding_count


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class _SafePageRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 3
    max_repeats = 1

    def redirect_request(self, request, response, code, message, headers, new_url):
        allowed, _ = _redirect_is_in_scope(request.full_url, new_url)
        if allowed:
            return super().redirect_request(request, response, code, message, headers, new_url)
        return None


def _update_assessment_progress(assessment_id, phase, message, **details):
    assessment = WebAssessment.objects.filter(
        pk=assessment_id,
        status=WebAssessment.Status.RUNNING,
    ).values('configuration').first()
    if not assessment:
        return None

    configuration = dict(assessment['configuration'] or {})
    progress = configuration.get('progress')
    progress = dict(progress) if isinstance(progress, dict) else {}
    progress.update(details)
    progress.update({
        'phase': phase,
        'message': message,
        'updated_at': timezone.now().isoformat(),
    })
    configuration['progress'] = progress
    if not WebAssessment.objects.filter(
        pk=assessment_id,
        status=WebAssessment.Status.RUNNING,
    ).update(configuration=configuration):
        return None
    return configuration


def execute_api_endpoint_check(assessment, endpoint):
    assessments = WebAssessment.objects.filter(pk=assessment.pk)
    if not assessments.exclude(status=WebAssessment.Status.CANCELLED).update(status=WebAssessment.Status.RUNNING):
        return 0
    running = assessments.filter(status=WebAssessment.Status.RUNNING)
    assessment.configuration = _update_assessment_progress(
        assessment.pk,
        'checking_endpoint',
        'Sending the configured safe HTTP check to the registered endpoint.',
    ) or assessment.configuration
    scanner = assessment.configuration.get('scanner', 'API_ENDPOINT_CHECK')
    safe_web_check = scanner == 'SAFE_WEB_CHECK'

    base = urlsplit(assessment.target.base_url.strip())
    if safe_web_check:
        page_url = urlunsplit(('', '', base.path or '/', base.query, base.fragment))
        endpoint_parts = urlsplit(page_url)
    else:
        endpoint_parts = urlsplit(endpoint.path.strip())
    decoded_path = unquote(endpoint_parts.path)
    path_segments = decoded_path.split('/')
    if (
        base.scheme not in ('http', 'https')
        or not base.hostname
        or base.username
        or base.password
        or endpoint_parts.scheme
        or endpoint_parts.netloc
        or endpoint_parts.fragment
        or not endpoint_parts.path.startswith('/')
        or endpoint_parts.path.startswith('//')
        or any(segment in ('.', '..') for segment in path_segments)
    ):
        assessment.status = WebAssessment.Status.FAILED
        assessment.configuration = {
            **assessment.configuration,
            'error': 'The registered endpoint must be an absolute path on its configured HTTP(S) target.',
            'progress': {
                'phase': 'failed',
                'message': 'The registered endpoint is not a valid path on its configured target.',
                'updated_at': timezone.now().isoformat(),
            },
        }
        running.update(status=assessment.status, configuration=assessment.configuration)
        return 0

    origin = urlunsplit((base.scheme, base.netloc, '', '', ''))
    endpoint_url = urljoin(f'{origin}/', endpoint_parts.path.lstrip('/'))
    if endpoint_parts.query:
        endpoint_url = f'{endpoint_url}?{endpoint_parts.query}'

    requested_method = endpoint.method.upper()
    tested_method = requested_method if requested_method in ('GET', 'HEAD', 'OPTIONS') else 'OPTIONS'
    if endpoint.requires_authentication or assessment.target.authentication_required:
        tested_method = 'OPTIONS'

    request_handle = urllib.request.Request(
        endpoint_url,
        headers={
            'Accept': '*/*',
            'User-Agent': 'SarmatSafeEndpointCheck/1.0',
        },
        method=tested_method,
    )
    timeout = getattr(settings, 'API_ENDPOINT_CHECK_TIMEOUT', 10)
    if not running.exists():
        return 0
    homepage_check = safe_web_check or (
        assessment.configuration.get('homepage_method') in ('GET', 'HEAD') and endpoint._state.adding
    )
    html_review = None
    decoded_body = None
    contact_form_review = None
    html_note = ''
    reviewed_url = endpoint_url
    try:
        redirect_handler = _SafePageRedirectHandler if safe_web_check and tested_method == 'GET' else _NoRedirectHandler
        opener = urllib.request.build_opener(redirect_handler)
        with opener.open(request_handle, timeout=timeout) as response:
            if redirect_handler is _SafePageRedirectHandler:
                reviewed_url = response.geturl() or endpoint_url
            response_status = response.status
            response_headers = response.headers
            content_type = response_headers.get('content-type', '').split(';', 1)[0].strip().lower()
            if homepage_check and tested_method == 'GET' and 200 <= response_status < 300 and content_type == 'text/html':
                limit_kib = 1024 if safe_web_check else 256
                limit = limit_kib * 1024
                try:
                    body = response.read(limit + 1)
                    if len(body) > limit:
                        html_note = f'HTML review skipped because the page exceeded {limit_kib} KiB.'
                    elif body:
                        decoded_body = body.decode('utf-8', errors='replace')
                        html_review = review_homepage_html(decoded_body, reviewed_url, response_headers)
                        if html_review is None:
                            html_note = 'The response HTML could not be parsed.'
                        elif safe_web_check:
                            contact_form_review = review_contact_form_abuse(decoded_body, reviewed_url)
                except (OSError, IncompleteRead):
                    html_note = 'The page headers were available, but the body could not be read.'
    except urllib.error.HTTPError as error:
        reviewed_url = error.geturl() or endpoint_url
        response_status = error.code
        response_headers = error.headers or {}
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, 'reason', error)
        assessment.status = WebAssessment.Status.FAILED
        assessment.configuration = {
            **assessment.configuration,
            'error': f'API endpoint request failed: {_network_error_detail(reason)}',
            'endpoint_url': endpoint_url,
            'requested_method': requested_method,
            'tested_method': tested_method,
            'progress': {
                'phase': 'failed',
                'message': 'The endpoint request failed before a response could be assessed.',
                'updated_at': timezone.now().isoformat(),
            },
        }
        running.update(status=assessment.status, configuration=assessment.configuration)
        return 0

    relevant_headers = (
        'cache-control',
        'content-security-policy',
        'content-type',
        'referrer-policy',
        'server',
        'strict-transport-security',
        'x-content-type-options',
        'x-frame-options',
    )
    headers = {
        name: response_headers.get(name)
        for name in relevant_headers
        if response_headers.get(name) is not None
    }
    observations = []
    reviewed = urlsplit(reviewed_url)
    displayed_url = urlunsplit((reviewed.scheme, reviewed.netloc, reviewed.path, '', ''))
    if reviewed_url != endpoint_url:
        observations.append(f'Reviewed the response after an in-scope redirect to {displayed_url}.')
    security_findings = []
    if tested_method != requested_method:
        observations.append(
            f'{requested_method} was not sent; {tested_method} was used to avoid an unsafe state-changing request or unauthenticated operation.'
        )
    if endpoint.requires_authentication or assessment.target.authentication_required:
        observations.append('No credentials are configured, so this check did not authenticate.')
    is_redirect = response_status in (301, 302, 303, 307, 308)
    if is_redirect:
        observations.append('This URL returned a redirect. The check evaluated the redirect response headers only.')
        try:
            redirect = urlsplit(urljoin(endpoint_url, response_headers.get('location') or ''))
            if response_headers.get('location') and redirect.scheme in ('http', 'https') and redirect.hostname and not redirect.username and not redirect.password:
                destination = urlunsplit((redirect.scheme, redirect.netloc, redirect.path, '', ''))
                observations.append(f'Redirect destination: {destination}')
        except ValueError:
            pass
    not_tested_evidence = (
        'Not tested: '
    )
    rule_results = {
        rule_id: {
            'status': 'Not tested',
            'evidence': not_tested_evidence + NOT_TESTED_REASONS[rule_id],
        }
        for rule_id in CHECKLIST_RULE_IDS
    }

    def record_rule(rule_id, applies, passed, evidence, failure):
        if not applies:
            rule_results[rule_id] = {'status': 'Not tested', 'evidence': evidence}
        elif passed:
            rule_results[rule_id] = {'status': 'Passed', 'evidence': evidence}
        else:
            rule_results[rule_id] = {'status': 'Finding recorded', 'evidence': evidence}
            observations.append(evidence)
            security_findings.append({
                **failure, 'description': evidence, 'evidence': evidence, 'rule_id': rule_id,
            })

    hsts = headers.get('strict-transport-security', '').strip()
    max_age = re.search(r'(?:^|;)\s*max-age\s*=\s*"?([0-9]+)"?\s*(?=;|$)', hsts, re.IGNORECASE)
    has_hsts = bool(max_age and max_age.group(1).lstrip('0'))
    if reviewed.scheme != 'https':
        hsts_evidence = 'The checked URL used HTTP. HSTS was not evaluated on this response.'
    elif not hsts:
        hsts_evidence = 'The HTTPS response did not include Strict-Transport-Security.'
    elif not has_hsts:
        hsts_evidence = 'Strict-Transport-Security did not specify a positive max-age.'
    else:
        hsts_evidence = 'Strict-Transport-Security specified a positive max-age.'
    record_rule('HDR-02', reviewed.scheme == 'https', has_hsts, hsts_evidence, {
        'title': 'Invalid Strict-Transport-Security header' if hsts else 'Missing Strict-Transport-Security header',
        'solution': 'Set a positive Strict-Transport-Security max-age after verifying HTTPS support.',
        'response_header': 'strict-transport-security',
    })
    nosniff = headers.get('x-content-type-options', '').strip().lower()
    record_rule('HDR-04', True, nosniff == 'nosniff',
                'X-Content-Type-Options was nosniff.' if nosniff == 'nosniff' else
                'X-Content-Type-Options did not specify nosniff.' if nosniff else
                'The response did not include X-Content-Type-Options.', {
        'title': 'Invalid X-Content-Type-Options header' if nosniff else 'Missing X-Content-Type-Options header',
        'solution': 'Set X-Content-Type-Options to nosniff.',
        'response_header': 'x-content-type-options',
    })
    content_type = str(headers.get('content-type', '')).lower()
    is_html_response = 'text/html' in content_type or 'application/xhtml+xml' in content_type
    frame_header = headers.get('x-frame-options', '').strip().upper()
    content_policy = headers.get('content-security-policy', '')
    has_frame_policy = bool(re.search(r'(?:^|[;,])\s*frame-ancestors\s+[^;,]+', content_policy, flags=re.IGNORECASE))
    has_frame_restriction = frame_header in ('DENY', 'SAMEORIGIN') or has_frame_policy
    applies_to_html = is_html_response and not is_redirect
    record_rule('HDR-03', applies_to_html, has_frame_restriction,
                'The response was a redirect or not HTML.' if not applies_to_html else
                'The HTML response included an explicit framing directive.' if has_frame_restriction else
                'The HTML response lacked a supported X-Frame-Options value or a CSP frame-ancestors directive.', {
        'title': 'Missing clickjacking protection header',
        'solution': 'Define permitted embedding origins with CSP frame-ancestors.',
        'response_header': 'x-frame-options, content-security-policy',
    })
    if homepage_check and applies_to_html:
        referrer = headers.get('referrer-policy', '').strip().lower()
        record_rule('HDR-05', True, bool(referrer),
                    'The server declared an explicit Referrer-Policy.' if referrer else
                    'The HTML response did not declare a Referrer-Policy header.', {
            'title': 'Missing Referrer-Policy header',
            'solution': 'Set an explicit policy appropriate for the site, such as strict-origin-when-cross-origin.',
            'response_header': 'referrer-policy',
        })
    if homepage_check:
        is_https = reviewed.scheme == 'https'
        record_rule('TLS-04', True, is_https,
                    'The checked URL used HTTPS.' if is_https else 'The checked URL returned a response over plain HTTP.', {
            'title': 'Homepage served over HTTP',
            'solution': 'Serve the site over HTTPS and redirect HTTP requests to HTTPS.',
            'response_header': 'URL scheme',
        })
    if hasattr(response_headers, 'get_all'):
        set_cookies = response_headers.get_all('Set-Cookie', [])
    else:
        cookie = response_headers.get('set-cookie')
        set_cookies = [cookie] if cookie else []
    missing_secure = sum(
        not any(attribute.strip().lower() == 'secure' for attribute in cookie.split(';')[1:])
        for cookie in set_cookies
    )
    if not set_cookies:
        cookie_evidence = 'This response did not set a cookie.'
    elif missing_secure:
        cookie_evidence = f'{missing_secure} of {len(set_cookies)} cookies lacked the Secure flag.'
    else:
        cookie_evidence = f'All {len(set_cookies)} cookies set by this response had the Secure flag.'
    record_rule('SESS-02', bool(set_cookies), missing_secure == 0, cookie_evidence, {
        'title': 'Set-Cookie without Secure flag',
        'solution': 'Set Secure on cookies that should only be sent over HTTPS, especially session cookies.',
        'response_header': 'set-cookie attribute summary',
    })
    rule_results['CFG-04'] = {
        'status': 'Not tested',
        'evidence': 'Private caching requires a signed-in response. This check did not authenticate.',
    }
    rule_results['API-04'] = {
        'status': 'Not tested',
        'evidence': 'One ordinary response does not establish bot protection or rate-limit enforcement.',
    }

    if html_note:
        observations.append(html_note)
    supplemental_checks = []
    if safe_web_check:
        unavailable_reason = html_note or (
            f'HTTP {response_status} returned a redirect without a final HTML page in scope.'
            if is_redirect else
            f'HTTP {response_status} did not provide an eligible HTML body for this check.'
        )
        supplemental_checks = review_requested_zap_alerts(
            decoded_body if html_review is not None else None,
            reviewed_url,
            response_headers,
            unavailable_reason=unavailable_reason,
        )
    if html_review is not None:
        observations.extend(issue['description'] for issue in html_review)
        security_findings.extend(html_review)
        csp_issue = next((issue for issue in html_review if issue['response_header'] == 'content-security-policy'), None)
        rule_results['HDR-01'] = {
            'status': 'Finding recorded' if csp_issue else 'Passed',
            'evidence': csp_issue['evidence'] if csp_issue else 'The HTML response included an enforced CSP header.',
        }
        if csp_issue:
            csp_issue['rule_id'] = 'HDR-01'
        dev_issue = next((issue for issue in html_review if issue['title'] == 'Vite development frontend exposed'), None)
        rule_results['CFG-01'] = {
            'status': 'Finding recorded' if dev_issue else 'Not tested',
            'evidence': dev_issue['evidence'] if dev_issue else 'No Vite development client reference was found. Server debug settings were not examined.',
        }
        if dev_issue:
            dev_issue['rule_id'] = 'CFG-01'
    elif homepage_check:
        rule_results['HDR-01'] = {'status': 'Not tested', 'evidence': 'No eligible HTML body was reviewed.'}

    finding_count = 0
    with transaction.atomic():
        if not running.update(status=WebAssessment.Status.COMPLETED):
            return 0
        for issue in security_findings:
            vulnerability, _ = Vulnerability.objects.get_or_create(
                cve='',
                cwe='693',
                title=issue['title'],
                defaults={'description': issue['description']},
            )
            Finding.objects.create(
                tenant=assessment.tenant,
                asset=assessment.target.asset,
                vulnerability=vulnerability,
                title=issue['title'],
                description=issue['description'],
                severity='LOW',
                normalized_data={
                    'scanner': 'SAFE_WEB_CHECK' if safe_web_check else 'API_ENDPOINT_CHECK',
                    'target': endpoint_url,
                    'endpoint_url': endpoint_url,
                    'assessment_id': str(assessment.id),
                    'requested_method': requested_method,
                    'tested_method': tested_method,
                    'http_status': response_status,
                    'cwe': '693',
                    'response_header': issue['response_header'],
                    'evidence': issue['evidence'],
                    'solution': issue['solution'],
                    **({'rule_id': issue['rule_id']} if 'rule_id' in issue else {}),
                },
            )
            finding_count += 1

        assessment.configuration = {
            **assessment.configuration,
            'scanner': 'SAFE_WEB_CHECK' if safe_web_check else 'API_ENDPOINT_CHECK',
            **({'api_endpoint': str(endpoint.pk)} if not endpoint._state.adding else {}),
            'endpoint_url': endpoint_url,
            'requested_method': requested_method,
            'tested_method': tested_method,
            'http_status': response_status,
            'response_headers': headers,
            'observations': observations,
            'findings_created': finding_count,
            'coverage': {
                'mode': (
                    '47-rule safe page review'
                    if safe_web_check
                    else 'single homepage response and HTML review'
                    if html_review is not None
                    else 'single endpoint response-header check'
                ),
                'requested_url': endpoint_url,
                **({'reviewed_url': displayed_url} if reviewed_url != endpoint_url else {}),
                'requested_method': requested_method,
                'tested_method': tested_method,
                'http_status': response_status,
                'response_body_inspected': html_review is not None,
                'rule_results': rule_results,
                **({'supplemental_checks': supplemental_checks} if safe_web_check else {}),
                **({'contact_form_review': contact_form_review} if contact_form_review is not None else {}),
            },
            'progress': {
                'phase': 'completed',
                'message': f'Endpoint check completed with HTTP {response_status}.',
                'updated_at': timezone.now().isoformat(),
            },
        }
        assessment.configuration.pop('error', None)
        assessment.save(update_fields=['configuration'])
    return finding_count


def _zap_alert_metadata(alert, target):
    return {
        'scanner': 'ZAP',
        'target': target,
        'cwe': (alert.findtext('cweid') or '').strip(),
        'risk': (alert.findtext('riskdesc') or '').strip(),
        'description': (alert.findtext('desc') or '').strip(),
        'solution': (alert.findtext('solution') or '').strip(),
        'reference': (alert.findtext('reference') or '').strip(),
        'uri': (alert.findtext('uri') or '').strip(),
        'method': (alert.findtext('method') or '').strip(),
        'parameter': (alert.findtext('param') or '').strip(),
        'attack': (alert.findtext('attack') or '').strip(),
        'evidence': (alert.findtext('evidence') or '').strip(),
    }


def _run_zap_process(command, assessment_id, timeout):
    deadline = time.monotonic() + timeout
    running = WebAssessment.objects.filter(pk=assessment_id, status=WebAssessment.Status.RUNNING)
    if not running.exists():
        return None
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        last_progress_update = 0
        try:
            while running.exists():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                elapsed = timeout - remaining
                if elapsed - last_progress_update >= 10:
                    _update_assessment_progress(
                        assessment_id,
                        'scanning',
                        f'ZAP is still scanning the configured base URL ({int(elapsed)} seconds elapsed).',
                        elapsed_seconds=int(elapsed),
                        timeout_seconds=timeout,
                    )
                    last_progress_update = elapsed
                try:
                    stdout, stderr = process.communicate(timeout=min(remaining, 1))
                except subprocess.TimeoutExpired:
                    continue
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            return None
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()


def execute_zap_for_assessment(assessment):
    def fail(message):
        current = WebAssessment.objects.filter(
            pk=assessment.pk,
            status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.RUNNING),
        ).values('configuration').first()
        if current:
            configuration = dict(current['configuration'] or {})
            configuration['error'] = message
            configuration['progress'] = {
                'phase': 'failed',
                'message': message,
                'updated_at': timezone.now().isoformat(),
            }
            WebAssessment.objects.filter(
                pk=assessment.pk,
                status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.RUNNING),
            ).update(status=WebAssessment.Status.FAILED, configuration=configuration)
        return 0

    java_path = shutil.which('java')
    java17 = r'C:\Program Files\Eclipse Adoptium\jre-17.0.21.10002-hotspot\bin\java.exe'
    if os.path.isfile(java17):
        java_path = java17
    zap_jar = r'C:\Program Files\ZAP\Zed Attack Proxy\zap-2.17.1.jar'
    if not os.path.isfile(zap_jar):
        return fail('OWASP ZAP is not installed.')

    if not java_path:
        return fail('A Java runtime is required to run OWASP ZAP.')

    base_url = assessment.target.base_url.strip()
    parsed = urlparse(base_url)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return fail('A valid HTTP or HTTPS URL is required.')

    if not WebAssessment.objects.filter(pk=assessment.pk).exclude(status=WebAssessment.Status.CANCELLED).update(
        status=WebAssessment.Status.RUNNING,
    ):
        return 0
    assessment.configuration = _update_assessment_progress(
        assessment.pk,
        'preparing',
        'Preparing an isolated ZAP workspace for the configured base URL.',
    ) or assessment.configuration
    zap_work_root = os.path.join(str(settings.BASE_DIR), '.runtime', 'zap')
    timeout_seconds = getattr(settings, 'WEB_ASSESSMENT_TIMEOUT', 300)
    try:
        os.makedirs(zap_work_root, exist_ok=True)
        zap_home = tempfile.mkdtemp(prefix=f'sarmat-zap-{assessment.id}-', dir=zap_work_root)
        report_path = os.path.join(zap_home, 'report.xml')
    except OSError as error:
        return fail(f'Cannot create ZAP working directory: {error}')
    try:
        proxy_port = _get_free_local_port()
    except OSError as error:
        return fail(f'Could not reserve a local port for ZAP: {error}')
    try:
        assessment.configuration = _update_assessment_progress(
            assessment.pk,
            'scanning',
            'ZAP is scanning the configured base URL. Registered API paths are not included.',
            elapsed_seconds=0,
            timeout_seconds=timeout_seconds,
        ) or assessment.configuration
        completed = _run_zap_process(
            [
                java_path,
                '-jar',
                zap_jar,
                '-dir',
                zap_home,
                '-config',
                'network.localServers.mainProxy.address=127.0.0.1',
                '-config',
                f'network.localServers.mainProxy.port={proxy_port}',
                '-cmd',
                '-quickurl',
                base_url,
                '-quickprogress',
                '-quickout',
                report_path,
            ],
            assessment.id,
            timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return fail(f'ZAP exceeded the {timeout_seconds}-second time limit.')
    except OSError as error:
        return fail(f'Could not start or complete OWASP ZAP: {error}')

    if completed is None:
        return 0
    if completed.returncode != 0 or not os.path.isfile(report_path):
        return fail((completed.stderr or completed.stdout or 'ZAP execution failed.').strip())

    assessment.configuration = _update_assessment_progress(
        assessment.pk,
        'reporting',
        'ZAP finished; validating the report before recording results.',
    ) or assessment.configuration
    try:
        root = ET.parse(report_path).getroot()
    except (OSError, ET.ParseError) as error:
        return fail(f'ZAP returned an unreadable XML report: {error}')

    if root.tag != 'OWASPZAPReport':
        return fail('ZAP returned an unexpected report format; no trustworthy result was recorded.')

    reported_sites = root.findall('./site')
    if not reported_sites:
        return fail('ZAP completed without reporting a scanned site. Check that the target is reachable, then retry.')

    site_details = [
        {
            'name': site.get('name', ''),
            'host': site.get('host', ''),
            'port': site.get('port', ''),
            'ssl': site.get('ssl', '').lower() == 'true',
        }
        for site in reported_sites
    ]
    alerts = root.findall('.//alertitem')
    alert_urls = {
        (instance.findtext('uri') or '').strip()
        for alert in alerts
        for instance in alert.findall('./instances/instance')
        if (instance.findtext('uri') or '').strip()
    }
    coverage = {
        'mode': 'ZAP quick URL scan',
        'requested_url': base_url,
        'reported_sites': site_details,
        'alert_groups': len(alerts),
        'alert_instances': sum(len(alert.findall('./instances/instance')) for alert in alerts),
        'alerted_url_count': len(alert_urls),
        'registered_api_paths_included': False,
    }

    finding_count = 0
    with transaction.atomic():
        current = WebAssessment.objects.filter(
            pk=assessment.pk,
            status=WebAssessment.Status.RUNNING,
        ).values('configuration').first()
        if not current:
            return 0
        configuration = dict(current['configuration'] or {})
        configuration['coverage'] = coverage
        configuration['findings_created'] = len(alerts)
        configuration.pop('error', None)
        configuration['progress'] = {
            'phase': 'completed',
            'message': f"ZAP completed for {len(site_details)} reported site(s) with {len(alerts)} alert group(s).",
            'updated_at': timezone.now().isoformat(),
        }
        if not WebAssessment.objects.filter(
            pk=assessment.pk,
            status=WebAssessment.Status.RUNNING,
        ).update(status=WebAssessment.Status.COMPLETED, configuration=configuration):
            return 0
        for alert in alerts:
            name = (alert.findtext('name') or 'ZAP web finding').strip()
            risk = (alert.findtext('riskdesc') or 'Medium').lower()
            severity = 'HIGH' if 'high' in risk else 'MEDIUM' if 'medium' in risk else 'LOW'
            description = (alert.findtext('desc') or '').strip()
            cwe = (alert.findtext('cweid') or '').strip()
            vulnerability_record, _ = Vulnerability.objects.get_or_create(
                cve='',
                cwe=cwe,
                title=name,
                defaults={'description': description},
            )
            normalized_data = _zap_alert_metadata(alert, base_url)
            normalized_data['assessment_id'] = str(assessment.id)
            Finding.objects.create(
                tenant=assessment.tenant,
                asset=assessment.target.asset,
                title=name,
                description=description,
                severity=severity,
                vulnerability=vulnerability_record,
                normalized_data=normalized_data,
            )
            finding_count += 1
    return finding_count
