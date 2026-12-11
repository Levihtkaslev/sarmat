from django.core.management.base import BaseCommand

from assets.models import AssetCriticality, AssetType, Environment


class Command(BaseCommand):
    help = 'Create default asset types, environments and criticality levels'

    def handle(self, *args, **options):
        for code, name in (
            ('SERVER', 'Server'), ('ENDPOINT', 'Endpoint'), ('DATABASE', 'Database'),
            ('WEBSITE', 'Website'), ('API', 'API'), ('NETWORK_DEVICE', 'Network Device'),
            ('CLOUD_RESOURCE', 'Cloud Resource'), ('CONTAINER', 'Container'),
        ):
            AssetType.objects.update_or_create(code=code, tenant=None, defaults={'name': name})

        for code, name in (
            ('PRODUCTION', 'Production'), ('STAGING', 'Staging'),
            ('DEVELOPMENT', 'Development'), ('TEST', 'Test'), ('DR', 'Disaster Recovery'),
        ):
            Environment.objects.update_or_create(code=code, tenant=None, defaults={'name': name})

        for code, name, score in (
            ('CRITICAL', 'Critical', 5), ('HIGH', 'High', 4), ('MEDIUM', 'Medium', 3),
            ('LOW', 'Low', 2), ('INFORMATIONAL', 'Informational', 1),
        ):
            AssetCriticality.objects.update_or_create(
                code=code,
                tenant=None,
                defaults={'name': name, 'score': score},
            )

        self.stdout.write(self.style.SUCCESS('Seeded asset master catalogs.'))
