from django.core.management.base import BaseCommand

from reports.models import ReportTemplate


class Command(BaseCommand):
    help = 'Seed standard report templates'

    def handle(self, *args, **options):
        templates = (
            ('Executive Security Summary', 'EXECUTIVE', 'PDF'),
            ('Security Audit Report', 'AUDIT', 'PDF'),
            ('Vulnerability Report', 'VULNERABILITY', 'PDF'),
            ('Risk Analysis Report', 'RISK', 'PDF'),
            ('Compliance Report', 'COMPLIANCE', 'PDF'),
            ('Asset Inventory Report', 'ASSET', 'EXCEL'),
            ('Remediation Report', 'REMEDIATION', 'PDF'),
        )
        for name, report_type, report_format in templates:
            ReportTemplate.objects.update_or_create(
                tenant=None,
                name=name,
                defaults={'report_type': report_type, 'format': report_format, 'is_active': True},
            )
        self.stdout.write(self.style.SUCCESS('Seeded report templates.'))
