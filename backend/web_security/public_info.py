import errno
import http.client
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from django.utils import timezone as django_timezone

from assets.models import Asset, AssetAddress
from .models import DomainOwnershipVerification, WebTarget


MAX_HTML_BYTES = 256 * 1024
REQUEST_TIMEOUT = 20
MAX_REDIRECTS = 5
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
INFO_HEADERS = (
    'allow',
    'access-control-allow-credentials',
    'access-control-allow-methods',
    'access-control-allow-origin',
    'cache-control',
    'content-language',
    'content-security-policy',
    'content-type',
    'location',
    'permissions-policy',
    'referrer-policy',
    'server',
    'strict-transport-security',
    'x-content-type-options',
    'x-frame-options',
    'x-powered-by',
)


class PublicInfoError(Exception):
    pass


def _network_error_detail(error):
    if getattr(error, 'winerror', None) == 10013 or error.errno == errno.EACCES:
        return (
            'Windows denied the backend outbound network socket (WinError 10013). '
            'Check Windows Firewall or endpoint-protection rules for the backend Python process, '
            'and use an administrator-approved network proxy if required.'
        )
    return str(error)


def _split_registered_url(value):
    try:
        return urlsplit(value)
    except ValueError as error:
        raise PublicInfoError('The registered URL is malformed.') from error


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw_socket = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


class _HomepageMetadata(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ''
        self.generator = ''
        self.html_language = ''
        self.description = ''
        self.keywords = ''
        self.viewport = ''
        self.robots = ''
        self.canonical_url = ''
        self.form_count = 0
        self.script_count = 0
        self.stylesheet_count = 0
        self.script_sources = []
        self.stylesheet_sources = []
        self.markup_markers = []
        self.license_links = []
        self._in_title = False
        self._anchor = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if 'data-reactroot' in attrs:
            self.markup_markers.append('data-reactroot')
        if 'ng-version' in attrs:
            self.markup_markers.append('ng-version')
        if any(name.startswith('data-v-') for name in attrs):
            self.markup_markers.append('data-v-')
        if (attrs.get('id') or '').strip().lower() == '__next_data__':
            self.markup_markers.append('__NEXT_DATA__')
        if tag == 'html':
            self.html_language = (attrs.get('lang') or '').strip()[:40]
        elif tag == 'title':
            self._in_title = True
        elif tag == 'form':
            self.form_count += 1
        elif tag == 'script':
            self.script_count += 1
            if attrs.get('src') and len(self.script_sources) < 100:
                self.script_sources.append(attrs['src'].strip())
        elif tag == 'meta' and (attrs.get('name') or '').strip().lower() == 'generator':
            self.generator = (attrs.get('content') or '').strip()[:200]
        elif tag == 'meta':
            name = (attrs.get('name') or '').strip().lower()
            content = (attrs.get('content') or '').strip()
            if name == 'description':
                self.description = content[:500]
            elif name == 'keywords':
                self.keywords = content[:500]
            elif name == 'viewport':
                self.viewport = content[:200]
            elif name == 'robots':
                self.robots = content[:200]
        elif tag == 'link':
            rel = (attrs.get('rel') or '').strip().lower().split()
            href = (attrs.get('href') or '').strip()
            if 'canonical' in rel:
                self.canonical_url = href[:2048]
            if 'stylesheet' in rel:
                self.stylesheet_count += 1
                if href and len(self.stylesheet_sources) < 100:
                    self.stylesheet_sources.append(href)
        elif tag == 'a':
            self._anchor = {
                'href': (attrs.get('href') or '').strip(),
                'rel': (attrs.get('rel') or '').strip(),
                'text': '',
            }

    def handle_data(self, data):
        if self._in_title:
            self.title = (self.title + data).strip()[:300]
        if self._anchor is not None:
            self._anchor['text'] = (self._anchor['text'] + data).strip()[:200]

    def handle_endtag(self, tag):
        if tag == 'title':
            self._in_title = False
        elif tag == 'a' and self._anchor is not None:
            anchor = self._anchor
            self._anchor = None
            label = f"{anchor['rel']} {anchor['text']} {anchor['href']}".lower()
            if re.search(r'licen[cs]e|terms|legal|copyright', label) and anchor['href']:
                self.license_links.append(anchor)


def _resolve_public_addresses(host, port):
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as error:
            raise PublicInfoError(f'Domain lookup failed: {_network_error_detail(error)}') from error
        addresses = list(dict.fromkeys(record[4][0] for record in records))

    if not addresses:
        raise PublicInfoError('The registered domain did not resolve to an address.')
    if any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise PublicInfoError('Lookup blocked because the registered domain resolves to a non-public network address.')
    return addresses


def _format_certificate_name(value):
    return ', '.join(
        f'{key}={item}'
        for group in value or ()
        for key, item in group
    )


def _certificate_info(connection, scheme):
    if scheme != 'https':
        return None

    certificate = connection.sock.getpeercert()
    if not certificate:
        return {'verified': False, 'error': 'The TLS peer certificate was not available.'}

    not_after = certificate.get('notAfter')
    expires_at = ssl.cert_time_to_seconds(not_after) if not_after else None
    remaining_days = None
    if expires_at is not None:
        remaining_days = int((expires_at - datetime.now(timezone.utc).timestamp()) // 86400)

    return {
        'verified': True,
        'subject': _format_certificate_name(certificate.get('subject')),
        'issuer': _format_certificate_name(certificate.get('issuer')),
        'valid_from': certificate.get('notBefore'),
        'valid_until': not_after,
        'days_until_expiry': remaining_days,
    }


def _cookie_summaries(response):
    cookie_headers = response.headers.get_all('Set-Cookie') or []
    summaries = []
    for cookie in cookie_headers:
        attributes = {
            part.partition('=')[0].strip().lower()
            for part in cookie.split(';')[1:]
        }
        same_site = next(
            (
                part.partition('=')[2].strip()
                for part in cookie.split(';')[1:]
                if part.partition('=')[0].strip().lower() == 'samesite'
            ),
            '',
        )
        summaries.append({
            'secure': 'secure' in attributes,
            'http_only': 'httponly' in attributes,
            'same_site': same_site,
        })
    return summaries


def _request_public_once(url, method):
    parsed = _split_registered_url(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise PublicInfoError('The registered URL must be an HTTP(S) URL without embedded credentials.')
    if any(ord(character) < 32 or ord(character) == 127 for character in parsed.path):
        raise PublicInfoError('The registered URL path contains unsupported control characters.')

    try:
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    except ValueError as error:
        raise PublicInfoError('The registered URL contains an invalid port.') from error
    addresses = _resolve_public_addresses(parsed.hostname, port)
    connection_type = _PinnedHTTPSConnection if parsed.scheme == 'https' else _PinnedHTTPConnection
    connection = connection_type(parsed.hostname, port, addresses[0], REQUEST_TIMEOUT)
    path = parsed.path or '/'
    if parsed.query:
        path += f'?{parsed.query}'
    try:
        connection.request(method, path, headers={
            'Accept': 'text/html,application/json;q=0.9,*/*;q=0.5',
            'User-Agent': 'Sarmat-Public-Info/1.0',
        })
        response = connection.getresponse()
        tls = _certificate_info(connection, parsed.scheme)
        headers = {
            name.lower(): response.getheader(name)
            for name in INFO_HEADERS
            if response.getheader(name) is not None
        }
        cookie_summaries = _cookie_summaries(response)
        content_type = (response.getheader('content-type') or '').split(';', 1)[0].strip().lower()
        body = b''
        truncated = False
        if (
            method == 'GET'
            and response.status not in REDIRECT_STATUSES
            and content_type in ('text/html', 'application/xhtml+xml')
        ):
            body = response.read(MAX_HTML_BYTES + 1)
            if len(body) > MAX_HTML_BYTES:
                body = body[:MAX_HTML_BYTES]
                truncated = True
        return {
            'status': response.status,
            'reason': response.reason,
            'headers': headers,
            'content_type': content_type,
            'body': body,
            'body_truncated': truncated,
            'cookies': cookie_summaries,
            'tls': tls,
            'dns_addresses': addresses,
            'url': url,
        }
    except (OSError, ssl.SSLError, http.client.HTTPException) as error:
        raise PublicInfoError(
            f'Could not retrieve public information: {_network_error_detail(error)}'
        ) from error
    finally:
        connection.close()


def _canonical_redirect_host(host):
    normalized = host.rstrip('.').lower()
    return normalized[4:] if normalized.startswith('www.') else normalized


def _redirect_is_in_scope(source_url, destination_url):
    source = _split_registered_url(source_url)
    destination = _split_registered_url(destination_url)
    if (
        destination.scheme not in ('http', 'https')
        or not destination.hostname
        or destination.username
        or destination.password
    ):
        return False, 'Redirect was not followed because its destination is not a valid public HTTP(S) URL.'
    if _canonical_redirect_host(source.hostname) != _canonical_redirect_host(destination.hostname):
        return False, 'Redirect was not followed because it points outside the registered domain.'
    if source.scheme == 'https' and destination.scheme != 'https':
        return False, 'Redirect was not followed because it would downgrade HTTPS to HTTP.'

    try:
        source_port = source.port or (443 if source.scheme == 'https' else 80)
        destination_port = destination.port or (443 if destination.scheme == 'https' else 80)
    except ValueError:
        return False, 'Redirect was not followed because its destination has an invalid port.'

    standard_ports = (
        source_port == (443 if source.scheme == 'https' else 80)
        and destination_port == (443 if destination.scheme == 'https' else 80)
    )
    same_custom_origin = (
        source.scheme == destination.scheme
        and source.hostname.lower() == destination.hostname.lower()
        and source_port == destination_port
    )
    if not standard_ports and not same_custom_origin:
        return False, 'Redirect was not followed because it changes to an unregistered port.'
    return True, ''


def _display_url(url):
    parsed = _split_registered_url(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, '', ''))


def _request_public_url(url, method):
    current_url = url
    redirect_chain = []
    for _ in range(MAX_REDIRECTS + 1):
        result = _request_public_once(current_url, method)
        location = result['headers'].get('location')
        if result['status'] not in REDIRECT_STATUSES:
            break
        if not location:
            result['redirect_note'] = 'Redirect was not followed because the response did not include a Location header.'
            break

        try:
            destination_url = urljoin(current_url, location)
            destination = _split_registered_url(destination_url)
            destination_url = urlunsplit((
                destination.scheme,
                destination.netloc,
                destination.path or '/',
                destination.query,
                '',
            ))
        except (ValueError, PublicInfoError):
            result['redirect_note'] = 'Redirect was not followed because its destination is malformed.'
            break

        if len(redirect_chain) >= MAX_REDIRECTS:
            result['redirect_note'] = f'Redirect limit reached ({MAX_REDIRECTS}); the next destination was not followed.'
            break
        in_scope, reason = _redirect_is_in_scope(current_url, destination_url)
        redirect_chain.append({
            'status': result['status'],
            'source_url': _display_url(current_url),
            'destination_url': _display_url(destination_url),
            'followed': in_scope,
        })
        if not in_scope:
            result['redirect_note'] = reason
            break
        current_url = destination_url
    else:
        result['redirect_note'] = f'Redirect limit reached ({MAX_REDIRECTS}).'

    result['url'] = result.get('url', current_url)
    result['redirect_chain'] = redirect_chain
    return result


def _resource_host(page_url, reference):
    try:
        candidate = urlsplit(urljoin(page_url, reference))
    except ValueError:
        return None
    if candidate.scheme not in ('http', 'https') or not candidate.hostname or candidate.username or candidate.password:
        return None
    return candidate.hostname.lower().rstrip('.')


def _technology_hints(parser, headers):
    references = parser.script_sources + parser.stylesheet_sources
    evidence = ' '.join([
        parser.generator,
        *parser.markup_markers,
        *references,
        headers.get('server', ''),
        headers.get('x-powered-by', ''),
    ])
    lowered = evidence.lower()
    hints = []

    def add(name, detail, confidence='medium'):
        hints.append({'name': name, 'evidence': detail, 'confidence': confidence})

    if 'wordpress' in lowered or 'wp-content/' in lowered or 'wp-includes/' in lowered:
        add('WordPress', 'Generator metadata or WordPress asset paths were visible.')
    if 'drupal' in lowered or '/sites/default/' in lowered:
        add('Drupal', 'Generator metadata or Drupal asset paths were visible.')
    if 'joomla' in lowered or '/media/system/' in lowered:
        add('Joomla', 'Generator metadata or Joomla asset paths were visible.')
    if '__next_data__' in lowered or '/_next/' in lowered:
        add('Next.js', 'Next.js page marker or asset path was visible.')
    if 'data-reactroot' in lowered or 'react-dom' in lowered or '/react.' in lowered:
        add('React', 'React-related markup or asset path was visible.')
    if 'ng-version' in lowered or 'angular' in lowered:
        add('Angular', 'Angular-related markup or asset path was visible.')
    if 'data-v-' in lowered or '/vue' in lowered:
        add('Vue.js', 'Vue-related markup or asset path was visible.')
    if 'jquery' in lowered:
        add('jQuery', 'A jQuery-related asset path was visible.')
    if 'bootstrap' in lowered:
        add('Bootstrap', 'A Bootstrap-related asset path was visible.')

    powered_by = headers.get('x-powered-by', '')
    if re.search(r'\bphp\b', powered_by, re.IGNORECASE):
        add('PHP runtime', 'The X-Powered-By response header identifies PHP.', 'high')
    elif re.search(r'\bexpress\b', powered_by, re.IGNORECASE):
        add('Node.js / Express', 'The X-Powered-By response header identifies Express.', 'high')
    elif 'asp.net' in powered_by.lower():
        add('ASP.NET platform', 'The X-Powered-By response header identifies ASP.NET.', 'high')
    elif 'servlet' in powered_by.lower():
        add('Java servlet platform', 'The X-Powered-By response header identifies a servlet container.', 'medium')

    language_hints = [{'name': 'HTML', 'evidence': 'The homepage returned HTML.', 'confidence': 'high'}]
    if parser.script_count:
        language_hints.append({
            'name': 'JavaScript',
            'evidence': f'{parser.script_count} script element(s) were present; script files were not fetched.',
            'confidence': 'high',
        })
    if any(hint['name'] == 'PHP runtime' for hint in hints):
        language_hints.append({
            'name': 'PHP',
            'evidence': 'The X-Powered-By header identified PHP.',
            'confidence': 'high',
        })
    return hints, language_hints


def _homepage_metadata(body, page_url, headers):
    parser = _HomepageMetadata()
    try:
        parser.feed(body.decode('utf-8', errors='replace'))
        parser.close()
    except (AssertionError, ValueError):
        return None, []

    origin = urlsplit(page_url)
    links = []
    for item in parser.license_links:
        try:
            candidate = urlsplit(urljoin(page_url, item['href']))
        except ValueError:
            continue
        if candidate.scheme not in ('http', 'https') or not candidate.hostname or candidate.username or candidate.password:
            continue
        links.append({
            'label': item['text'] or item['rel'] or 'License or legal information',
            'url': urlunsplit((candidate.scheme, candidate.netloc, candidate.path, candidate.query, '')),
            'same_origin': (candidate.scheme, candidate.netloc) == (origin.scheme, origin.netloc),
        })
    resources = parser.script_sources + parser.stylesheet_sources
    resource_hosts = set()
    for reference in resources:
        host = _resource_host(page_url, reference)
        if host:
            resource_hosts.add(host)
    resource_hosts = sorted(resource_hosts)
    page_hostname = (urlsplit(page_url).hostname or '').lower().rstrip('.')
    external_resource_hosts = [host for host in resource_hosts if host != page_hostname]
    technology_hints, language_hints = _technology_hints(parser, headers)
    canonical_url = ''
    if parser.canonical_url:
        host = _resource_host(page_url, parser.canonical_url)
        if host:
            canonical = urlsplit(urljoin(page_url, parser.canonical_url))
            canonical_url = urlunsplit((canonical.scheme, canonical.netloc, canonical.path, '', ''))
    page = {
        'title': parser.title,
        'generator': parser.generator,
        'language': parser.html_language or headers.get('content-language', ''),
        'description': parser.description,
        'keywords': parser.keywords,
        'viewport': parser.viewport,
        'robots': parser.robots,
        'canonical_url': canonical_url,
        'form_count': parser.form_count,
        'script_count': parser.script_count,
        'stylesheet_count': parser.stylesheet_count,
        'resource_host_count': len(resource_hosts),
        'resource_hosts': resource_hosts[:20],
        'external_resource_host_count': len(external_resource_hosts),
        'external_resource_hosts': external_resource_hosts[:20],
        'technology_hints': technology_hints,
        'language_hints': language_hints,
        'html_truncated': False,
    }
    return page, links[:20]


def _hostname_from_value(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = urlsplit(value if '://' in value else f'//{value}')
        hostname = parsed.hostname
    except ValueError:
        return None
    if not hostname:
        return None
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    try:
        return hostname.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None


def _normalize_subdomain_candidate(value):
    hostname = _hostname_from_value(value)
    if not hostname or not re.fullmatch(
        r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',
        hostname,
    ):
        return None
    return hostname


def known_subdomain_source(target, value):
    hostname = _normalize_subdomain_candidate(value)
    try:
        ipaddress.ip_address(hostname or '')
        return None
    except ValueError:
        pass
    if not hostname:
        return None

    root = _canonical_redirect_host(urlsplit(target.base_url).hostname or '')
    if not root or hostname == root or not hostname.endswith(f'.{root}'):
        return None

    tenant_assets = Asset.objects.filter(tenant=target.tenant).prefetch_related('addresses')
    for asset in tenant_assets:
        values = [asset.hostname]
        values.extend(
            address.address
            for address in asset.addresses.all()
            if address.address_type in (
                AssetAddress.AddressType.HOSTNAME,
                AssetAddress.AddressType.DOMAIN,
                AssetAddress.AddressType.URL,
            )
        )
        if any(_hostname_from_value(item) == hostname for item in values):
            return hostname, 'tenant_inventory'

    if any(
        _hostname_from_value(value) == hostname
        for value in WebTarget.objects.filter(tenant=target.tenant).values_list('base_url', flat=True)
    ):
        return hostname, 'tenant_inventory'

    cached = DomainOwnershipVerification.objects.filter(
        tenant=target.tenant,
        domain__iexact=root,
    ).exclude(last_discovered_at__isnull=True)
    if any(
        _normalize_subdomain_candidate(item) == hostname
        for record in cached
        for item in record.discovered_hostnames
    ):
        return hostname, 'certificate_transparency'
    return None


def _subdomain_summary(target, hostname):
    domain = _canonical_redirect_host(hostname)
    if not domain:
        return None
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass

    registered_hostnames = set()
    tenant_assets = Asset.objects.filter(tenant=target.tenant).prefetch_related('addresses')
    for asset in tenant_assets:
        values = [asset.hostname]
        values.extend(
            address.address
            for address in asset.addresses.all()
            if address.address_type in (
                AssetAddress.AddressType.HOSTNAME,
                AssetAddress.AddressType.DOMAIN,
                AssetAddress.AddressType.URL,
            )
        )
        for value in values:
            candidate = _hostname_from_value(value)
            if candidate and candidate != domain and candidate.endswith(f'.{domain}'):
                registered_hostnames.add(candidate)
    for value in WebTarget.objects.filter(tenant=target.tenant).values_list('base_url', flat=True):
        candidate = _hostname_from_value(value)
        if candidate and candidate != domain and candidate.endswith(f'.{domain}'):
            registered_hostnames.add(candidate)

    cached = DomainOwnershipVerification.objects.filter(
        tenant=target.tenant,
        domain__iexact=domain,
    ).exclude(last_discovered_at__isnull=True).order_by('-last_discovered_at').first()
    ct_hostnames = sorted({
        candidate
        for candidate in (
            _hostname_from_value(value)
            for value in (cached.discovered_hostnames if cached else [])
        )
        if candidate and candidate != domain and candidate.endswith(f'.{domain}')
    })
    return {
        'domain': domain,
        'registered_count': len(registered_hostnames),
        'registered_hostnames': sorted(registered_hostnames)[:50],
        'registered_truncated': len(registered_hostnames) > 50,
        'certificate_transparency': {
            'available': cached is not None,
            'source': 'Certificate Transparency',
            'count': len(ct_hostnames) if cached else None,
            'hostnames': ct_hostnames[:50],
            'truncated': bool(cached and (cached.discovery_truncated or len(ct_hostnames) > 50)),
            'last_checked_at': cached.last_discovered_at.isoformat() if cached else None,
            'note': (
                'Passive certificate records are incomplete suggestions; they do not prove that a hostname is active or owned.'
                if cached else
                'No cached Certificate Transparency lookup is available yet.'
            ),
        },
    }


def _security_indicator_summary(headers, tls, final_scheme, content_type):
    is_html = content_type in ('text/html', 'application/xhtml+xml')
    framing = bool(headers.get('x-frame-options')) or (
        'frame-ancestors' in (headers.get('content-security-policy') or '').lower()
    )
    checks = [
        {
            'name': 'HTTPS',
            'status': 'present' if final_scheme == 'https' else 'missing',
            'evidence': 'Final URL uses HTTPS.' if final_scheme == 'https' else 'Final URL uses HTTP.',
        },
        {
            'name': 'TLS certificate validation',
            'status': ('present' if tls and tls.get('verified') else 'missing') if final_scheme == 'https' else 'not_applicable',
            'evidence': 'TLS certificate verified by the system trust store.' if final_scheme == 'https' and tls and tls.get('verified') else 'TLS certificate was not verified.' if final_scheme == 'https' else 'HTTPS is not in use.',
        },
        {
            'name': 'Strict-Transport-Security',
            'status': ('present' if headers.get('strict-transport-security') else 'missing') if final_scheme == 'https' else 'not_applicable',
            'evidence': 'Header present.' if headers.get('strict-transport-security') else 'Header absent on the HTTPS response.' if final_scheme == 'https' else 'Only relevant to HTTPS.',
        },
        {
            'name': 'Content-Security-Policy',
            'status': ('present' if headers.get('content-security-policy') else 'missing') if is_html else 'not_applicable',
            'evidence': 'Header present.' if headers.get('content-security-policy') else 'Header absent on the HTML response.' if is_html else 'HTML response was not observed.',
        },
        {
            'name': 'X-Content-Type-Options',
            'status': ('present' if headers.get('x-content-type-options') else 'missing') if is_html else 'not_applicable',
            'evidence': 'Header present.' if headers.get('x-content-type-options') else 'Header absent on the HTML response.' if is_html else 'HTML response was not observed.',
        },
        {
            'name': 'Framing restriction',
            'status': ('present' if framing else 'missing') if is_html else 'not_applicable',
            'evidence': 'X-Frame-Options or CSP frame-ancestors present.' if framing else 'No recognized framing restriction on the HTML response.' if is_html else 'HTML response was not observed.',
        },
        {
            'name': 'Referrer-Policy',
            'status': ('present' if headers.get('referrer-policy') else 'missing') if is_html else 'not_applicable',
            'evidence': 'Header present.' if headers.get('referrer-policy') else 'Header absent on the HTML response.' if is_html else 'HTML response was not observed.',
        },
        {
            'name': 'Permissions-Policy',
            'status': ('present' if headers.get('permissions-policy') else 'missing') if is_html else 'not_applicable',
            'evidence': 'Header present.' if headers.get('permissions-policy') else 'Header absent on the HTML response.' if is_html else 'HTML response was not observed.',
        },
    ]
    evaluated = [check for check in checks if check['status'] != 'not_applicable']
    present_count = sum(check['status'] == 'present' for check in evaluated)
    return {
        'present_count': present_count,
        'evaluated_count': len(evaluated),
        'percentage_present': round(present_count * 100 / len(evaluated)) if evaluated else None,
        'checks': checks,
        'disclaimer': 'This percentage measures only the presence of these passive indicators. It is not a percentage of security or proof the site is safe.',
    }


def collect_public_info(target, endpoint=None):
    base = _split_registered_url(target.base_url.strip())
    if (
        base.scheme not in ('http', 'https')
        or not base.hostname
        or base.username
        or base.password
        or base.fragment
    ):
        raise PublicInfoError('The registered target must be an HTTP(S) URL without credentials or a fragment.')

    method = 'GET'
    query_omitted = False
    if endpoint is not None:
        endpoint_parts = _split_registered_url(endpoint.path.strip())
        decoded_path = unquote(endpoint_parts.path)
        if (
            endpoint_parts.scheme
            or endpoint_parts.netloc
            or endpoint_parts.fragment
            or not endpoint_parts.path.startswith('/')
            or endpoint_parts.path.startswith('//')
            or any(ord(character) < 32 or ord(character) == 127 for character in decoded_path)
            or any(segment in ('.', '..') for segment in decoded_path.split('/'))
        ):
            raise PublicInfoError('The registered API endpoint must be a same-origin absolute path.')
        request_url = urlunsplit((base.scheme, base.netloc, endpoint_parts.path, '', ''))
        method = 'OPTIONS'
        query_omitted = bool(endpoint_parts.query)
    else:
        request_url = urlunsplit((base.scheme, base.netloc, base.path or '/', '', ''))

    result = _request_public_url(request_url, method)
    final_url = result.get('url', request_url)
    redirect_chain = result.get('redirect_chain', [])
    headers = result['headers']
    page = None
    license_links = []
    if method == 'GET' and result['body']:
        page, license_links = _homepage_metadata(result['body'], final_url, headers)
        if page is not None:
            page['html_truncated'] = result['body_truncated']

    observations = []
    final_scheme = _split_registered_url(final_url).scheme
    if final_scheme != 'https':
        observations.append('The registered URL uses HTTP; this request is not encrypted in transit.')
    elif result['tls'] and result['tls'].get('verified') and result['tls'].get('days_until_expiry') is not None:
        days = result['tls']['days_until_expiry']
        observations.append(
            f'The HTTPS certificate was validated and expires in {days} day(s).'
            if days >= 0 else
            f'The HTTPS certificate has expired {-days} day(s) ago.'
        )

    if result['content_type'] in ('text/html', 'application/xhtml+xml') and result['status'] not in (301, 302, 303, 307, 308):
        if not headers.get('content-security-policy'):
            observations.append('The HTML response did not include a Content-Security-Policy header.')
        if not headers.get('strict-transport-security') and final_scheme == 'https':
            observations.append('The HTTPS response did not include a Strict-Transport-Security header.')
        if not headers.get('x-content-type-options'):
            observations.append('The HTML response did not include X-Content-Type-Options.')
        if not headers.get('x-frame-options') and 'frame-ancestors' not in (headers.get('content-security-policy') or '').lower():
            observations.append('The HTML response did not expose a recognized framing restriction.')
        if not headers.get('referrer-policy'):
            observations.append('The HTML response did not include a Referrer-Policy header.')

    for index, cookie in enumerate(result['cookies'], start=1):
        missing = [
            label for label, present in (
                ('Secure', cookie['secure']),
                ('HttpOnly', cookie['http_only']),
                ('SameSite', bool(cookie['same_site'])),
            ) if not present
        ]
        if missing:
            observations.append(f'Set-Cookie #{index} lacks {", ".join(missing)}.')

    if headers.get('server') or headers.get('x-powered-by'):
        observations.append('The response exposes server/framework banner headers; review whether these are needed.')
    if redirect_chain and not result.get('redirect_note'):
        observations.append(f'Followed {len(redirect_chain)} in-domain redirect(s) and inspected the final response.')
    if result.get('redirect_note'):
        observations.append(result['redirect_note'])
    if method == 'OPTIONS' and result['status'] in (405, 501):
        observations.append('The API endpoint did not provide OPTIONS metadata; no GET or state-changing method was sent.')
    if query_omitted:
        observations.append('The registered endpoint query string was omitted to avoid sending saved query values.')
    if target.authentication_required or (endpoint and endpoint.requires_authentication):
        observations.append('Authentication is marked as required; this info request sent no credentials and may see only public or denied metadata.')
    if not license_links:
        observations.append(
            'No public license or legal link was detected on the checked homepage.'
            if method == 'GET' else
            'No license or legal link was exposed by this API endpoint; check the parent website info for public legal links.'
        )
    if result['body_truncated']:
        observations.append(f'HTML metadata parsing was limited to the first {MAX_HTML_BYTES // 1024} KB.')
    observations.append('These are passive public indicators, not an exploitability test or proof that the target is safe.')
    content_type_for_checks = result['content_type'] if result['status'] not in REDIRECT_STATUSES else ''
    security_indicators = _security_indicator_summary(
        headers,
        result['tls'],
        final_scheme,
        content_type_for_checks,
    )
    subdomains = _subdomain_summary(
        target,
        _split_registered_url(final_url).hostname or '',
    )

    return {
        'target_url': target.base_url,
        'request_url': request_url,
        'final_url': _display_url(final_url),
        'request_method': method,
        'checked_at': django_timezone.now().isoformat(),
        'http_status': result['status'],
        'http_reason': result['reason'],
        'content_type': result['content_type'],
        'redirect_location': headers.get('location'),
        'redirect_chain': redirect_chain,
        'redirect_note': result.get('redirect_note'),
        'tls': result['tls'],
        'dns_addresses': result.get('dns_addresses', []),
        'headers': headers,
        'cookies': result['cookies'],
        'page': page,
        'technology_hints': page['technology_hints'] if page else [],
        'language_hints': page['language_hints'] if page else [],
        'subdomains': subdomains,
        'security_indicators': security_indicators,
        'license_links': license_links,
        'license_note': (
            'Links were identified from the public page only; the scanner does not determine legal ownership or license terms.'
            if license_links else
            'No license or legal link was identified on the checked homepage.'
            if method == 'GET' else
            'This API endpoint did not expose a license or legal link. The parent website homepage was not requested.'
        ),
        'observations': observations,
        'authentication_required': bool(
            target.authentication_required
            or (endpoint and endpoint.requires_authentication)
        ),
    }
