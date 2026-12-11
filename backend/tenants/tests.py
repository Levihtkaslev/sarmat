from django.test import TestCase

from .entitlements import TenantEntitlement
from .models import Subscription, SubscriptionPlan, Tenant


class TenantEntitlementTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='TEST', name='Test Tenant')
        self.plan = SubscriptionPlan.objects.create(
            code='TEST_PLAN',
            name='Test',
            monthly_asset_limit=10,
            monthly_scan_limit=10,
            ai_request_limit=10,
            agent_limit=10,
        )
        Subscription.objects.create(tenant=self.tenant, plan=self.plan, status='ACTIVE')

    def test_active_entitlement(self):
        subscription = TenantEntitlement(self.tenant).validate_active()
        self.assertEqual(subscription.plan.code, 'TEST_PLAN')

    def test_usage_increment(self):
        usage = TenantEntitlement(self.tenant).increment_usage('assets_used')
        self.assertEqual(usage.assets_used, 1)
