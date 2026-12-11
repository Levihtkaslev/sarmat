from django.core.management.base import BaseCommand

from audits.models import ScanProfile
from scanners.models import ScannerEngine


class Command(BaseCommand):
    help = 'Seed the initial scanner engine catalog'

    def handle(self, *args, **options):
        ScannerEngine.objects.update_or_create(
            tenant=None,
            code='NMAP',
            defaults={'name': 'Nmap Network Scanner', 'is_active': True},
        )
        ScannerEngine.objects.update_or_create(
            tenant=None,
            code='TRIVY',
            defaults={'name': 'Trivy Dependency Scanner', 'is_active': True},
        )
        ScannerEngine.objects.update_or_create(
            tenant=None,
            code='ZAP',
            defaults={'name': 'OWASP ZAP Web Scanner', 'is_active': True},
        )
        for code, name, configuration in (
            ('NMAP-DEFAULT', 'Default Nmap scan', {'ports': '1-1024'}),
            ('TRIVY-FILESYSTEM', 'Trivy filesystem scan', {'target': ''}),
            ('ZAP-QUICK', 'ZAP quick web scan', {'scanner': 'ZAP'}),
        ):
            ScanProfile.objects.update_or_create(
                tenant=None,
                code=code,
                defaults={'name': name, 'configuration': configuration},
            )
        self.stdout.write(self.style.SUCCESS('Seeded scanner engines.'))
