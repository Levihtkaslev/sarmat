import hashlib
from pathlib import Path

from django.db import transaction
from rest_framework.exceptions import ValidationError

from audits.models import ScanProfile
from findings.models import Finding, Vulnerability
from scanners.homepage_review import review_homepage_html
from .models import WebAssessment

MAX_FILES = 20
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 5 * MAX_FILE_BYTES


def save_html_review(uploads, target, audit):
    if not 1 <= len(uploads) <= MAX_FILES:
        raise ValidationError({'pages': f'Choose between 1 and {MAX_FILES} HTML files.'})
    if sum(upload.size for upload in uploads) > MAX_TOTAL_BYTES:
        raise ValidationError({'pages': 'The combined upload must be 5 MB or smaller.'})

    digest = hashlib.sha256(b'sarmat-offline-html-review-v1\0')
    reviewed = []
    for upload in sorted(uploads, key=lambda file: file.name):
        filename = upload.name
        if Path(filename).suffix.lower() not in ('.html', '.htm'):
            raise ValidationError({'pages': f'{filename} must be an HTML file.'})
        if reviewed and reviewed[-1][0] == filename:
            raise ValidationError({'pages': f'Rename duplicate file {filename} before uploading.'})
        content = upload.read(MAX_FILE_BYTES + 1)
        if not content or len(content) > MAX_FILE_BYTES:
            raise ValidationError({'pages': f'{filename} must contain HTML and be 1 MB or smaller.'})
        try:
            html = content.decode('utf-8-sig')
        except UnicodeError:
            raise ValidationError({'pages': f'{filename} must use UTF-8 encoding.'}) from None
        findings = review_homepage_html(html, target.base_url, headers=None)
        if findings is None:
            raise ValidationError({'pages': f'{filename} could not be parsed as HTML.'})
        digest.update(filename.encode('utf-8') + b'\0' + hashlib.sha256(content).digest())
        reviewed.append((filename, findings))

    configuration = {
        'scanner': 'OFFLINE_HTML_REVIEW',
        'findings_created': sum(len(findings) for _, findings in reviewed),
        'coverage': {
            'mode': 'Offline review of supplied HTML pages',
            'reviewed_files': [name for name, _ in reviewed],
        },
    }
    with transaction.atomic():
        profile, _ = ScanProfile.objects.get_or_create(
            tenant_id=target.tenant_id, code='HTML-REVIEW',
            defaults={'name': 'Offline HTML review', 'configuration': {'scanner': 'OFFLINE_HTML_REVIEW'}},
        )
        assessment, created = WebAssessment.objects.get_or_create(
            tenant_id=target.tenant_id, target=target, audit=audit, import_digest=digest.hexdigest(),
            defaults={'profile': profile, 'status': WebAssessment.Status.COMPLETED, 'configuration': configuration},
        )
        if created and configuration['findings_created']:
            category, _ = Vulnerability.objects.get_or_create(cve='', cwe='', title='Offline HTML review finding')
            Finding.objects.bulk_create([
                Finding(
                    tenant_id=target.tenant_id, asset=target.asset, vulnerability=category,
                    title=issue['title'], description=issue['description'], severity='LOW',
                    normalized_data={
                        **issue, 'scanner': 'OFFLINE_HTML_REVIEW', 'source_file': filename,
                        'target': target.base_url, 'assessment_id': str(assessment.id),
                    },
                )
                for filename, issues in reviewed for issue in issues
            ])
    return assessment, created
