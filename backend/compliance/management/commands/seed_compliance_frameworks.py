from django.core.management.base import BaseCommand

from compliance.models import ComplianceFramework, FrameworkVersion


class Command(BaseCommand):
    help = 'Seed initial compliance framework catalog and versions'

    def handle(self, *args, **options):
        frameworks = (
            ('ISO27001', 'ISO 27001', 'Information security management controls'),
            ('SOC2', 'SOC 2', 'Trust Services Criteria controls'),
            ('PCIDSS', 'PCI DSS', 'Payment card security requirements'),
            ('NIST', 'NIST', 'Cybersecurity Framework controls'),
            ('CIS', 'CIS Benchmarks', 'Configuration security benchmarks'),
        )
        for code, name, description in frameworks:
            framework, _ = ComplianceFramework.objects.update_or_create(
                tenant=None,
                code=code,
                defaults={'name': name, 'description': description, 'is_active': True},
            )
            FrameworkVersion.objects.get_or_create(
                framework=framework,
                version='INITIAL',
                defaults={'is_current': True},
            )
        self.stdout.write(self.style.SUCCESS('Seeded compliance frameworks and versions.'))
