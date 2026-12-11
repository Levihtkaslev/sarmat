from django.core.management.base import BaseCommand

from tenants.models import SubscriptionPlan


class Command(BaseCommand):
    help = 'Seed MVP subscription plans'

    def handle(self, *args, **options):
        plans = (
            ('FREE', 'Free', 25, 50, 100, 1),
            ('PRO', 'Professional', 500, 1000, 5000, 10),
            ('ENTERPRISE', 'Enterprise', 10000, 100000, 100000, 100),
        )
        for code, name, assets, scans, ai_requests, agents in plans:
            SubscriptionPlan.objects.update_or_create(
                code=code,
                defaults={
                    'name': name,
                    'monthly_asset_limit': assets,
                    'monthly_scan_limit': scans,
                    'ai_request_limit': ai_requests,
                    'agent_limit': agents,
                    'is_active': True,
                },
            )
        self.stdout.write(self.style.SUCCESS('Seeded Sarmat subscription plans.'))
