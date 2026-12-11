from django.core.management.base import BaseCommand

from risks.models import RiskLevel


class Command(BaseCommand):
    help = 'Create default risk score bands'

    def handle(self, *args, **options):
        bands = (
            ('LOW', 'Low', 0, 24),
            ('MEDIUM', 'Medium', 25, 49),
            ('HIGH', 'High', 50, 74),
            ('CRITICAL', 'Critical', 75, 100),
        )
        for code, name, minimum, maximum in bands:
            RiskLevel.objects.update_or_create(
                tenant=None,
                code=code,
                defaults={'name': name, 'minimum_score': minimum, 'maximum_score': maximum},
            )
        self.stdout.write(self.style.SUCCESS('Seeded risk score bands.'))
