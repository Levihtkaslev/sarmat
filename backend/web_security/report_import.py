import hashlib
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from django.db import transaction
from rest_framework.exceptions import ValidationError

from audits.models import ScanProfile
from findings.models import Finding, Vulnerability
from scanners.service import _zap_alert_metadata
from .models import WebAssessment


MAX_REPORT_BYTES = 5 * 1024 * 1024


def _origin(url):
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
        raise ValueError('Expected an HTTP or HTTPS website URL.')
    return parts.scheme, parts.hostname.lower(), parts.port or (443 if parts.scheme == 'https' else 80)


def import_zap_report(upload, target, audit):
    raw = upload.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValidationError({'report': 'The XML report must be 5 MB or smaller.'})
    try:
        xml = raw.decode('utf-8-sig')
        if '<!DOCTYPE' in xml.upper() or '<!ENTITY' in xml.upper():
            raise ValueError('XML document types and entities are unsupported.')
        report = ElementTree.fromstring(xml)
        sites = report.findall('./site')
        if report.tag != 'OWASPZAPReport' or not sites:
            raise ValueError('Choose a ZAP Traditional XML report containing at least one site.')
        origin = _origin(target.base_url)
        for site in sites:
            if _origin(site.get('name', '')) != origin:
                raise ValueError('Every site in the report must match the selected website origin.')
        alerts = [alert for site in sites for alert in site.findall('./alerts/alertitem')]
        urls = set()
        for alert in alerts:
            entries = [alert, *alert.findall('./instances/instance')]
            for entry in entries:
                address = (entry.findtext('uri') or '').strip()
                if address:
                    address = urljoin(target.base_url, address)
                    if _origin(address) != origin:
                        raise ValueError('A finding references a different website origin.')
                    urls.add(address)
    except (UnicodeError, ElementTree.ParseError, ValueError) as error:
        raise ValidationError({'report': str(error)}) from None

    configuration = {
        'scanner': 'ZAP_REPORT_IMPORT',
        'findings_created': len(alerts),
        'coverage': {
            'mode': 'Imported ZAP XML report',
            'requested_url': target.base_url,
            'alert_groups': len(alerts),
            'alerted_url_count': len(urls),
        },
    }
    with transaction.atomic():
        profile, _ = ScanProfile.objects.get_or_create(
            tenant_id=target.tenant_id, code='REPORT-IMPORT',
            defaults={'name': 'Imported ZAP report', 'configuration': {'scanner': 'ZAP_REPORT_IMPORT'}},
        )
        assessment, created = WebAssessment.objects.get_or_create(
            tenant_id=target.tenant_id, target=target, audit=audit,
            import_digest=hashlib.sha256(raw).hexdigest(),
            defaults={'profile': profile, 'status': WebAssessment.Status.COMPLETED, 'configuration': configuration},
        )
        if created:
            vulnerability = None
            if alerts:
                vulnerability, _ = Vulnerability.objects.get_or_create(
                    cve='', cwe='', title='Imported ZAP report finding',
                )
            for alert in alerts:
                title = ((alert.findtext('name') or alert.findtext('alert') or '').strip() or 'ZAP web finding')[:300]
                metadata = _zap_alert_metadata(alert, target.base_url)
                metadata.pop('attack', None)
                metadata.update({'scanner': 'ZAP_REPORT_IMPORT', 'assessment_id': str(assessment.id)})
                metadata['instances'] = [
                    {key: (entry.findtext(key) or '').strip() for key in ('uri', 'method', 'param', 'evidence')}
                    for entry in alert.findall('./instances/instance')
                ]
                severity = {'0': 'INFORMATIONAL', '1': 'LOW', '2': 'MEDIUM', '3': 'HIGH'}.get(
                    (alert.findtext('riskcode') or '').strip(), 'UNKNOWN',
                )
                Finding.objects.create(
                    tenant_id=target.tenant_id, asset=target.asset, vulnerability=vulnerability,
                    title=title, description=metadata['description'], severity=severity, normalized_data=metadata,
                )
    return assessment, created
