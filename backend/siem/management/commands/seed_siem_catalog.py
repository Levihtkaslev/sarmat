from django.core.management.base import BaseCommand

from siem.models import DetectionRule, ThreatFeed


class Command(BaseCommand):
    help = 'Seed initial SIEM detection rules and threat feed catalog'

    def handle(self, *args, **options):
        DetectionRule.objects.update_or_create(
            tenant=None,
            name='Repeated Authentication Failures',
            defaults={'rule_type': 'CORRELATION', 'query': 'event_type=AUTH_FAILURE', 'severity': 'HIGH', 'is_active': True},
        )
        DetectionRule.objects.update_or_create(
            tenant=None,
            name='Malicious IOC Match',
            defaults={'rule_type': 'THREAT_INTELLIGENCE', 'query': 'ioc_match=true', 'severity': 'CRITICAL', 'is_active': True},
        )
        ThreatFeed.objects.update_or_create(
            tenant=None,
            name='Local IOC Catalog',
            defaults={'feed_type': 'LOCAL', 'is_active': True},
        )
        self.stdout.write(self.style.SUCCESS('Seeded SIEM detection and threat catalogs.'))
