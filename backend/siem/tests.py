from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import TenantMembership, User
from tenants.models import Tenant

from siem.models import SecurityAlert, SecurityEvent


class SecurityAlertTenantAccessTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(email='analyst@example.test', password='test-password')
        self.tenant = Tenant.objects.create(code='tenant-a', name='Tenant A')
        self.other_tenant = Tenant.objects.create(code='tenant-b', name='Tenant B')
        TenantMembership.objects.create(tenant=self.tenant, user=self.user)
        self.event = SecurityEvent.objects.create(
            tenant=self.tenant,
            source='test',
            event_type='MALWARE_DETECTION',
            occurred_at=timezone.now(),
        )
        self.other_event = SecurityEvent.objects.create(
            tenant=self.other_tenant,
            source='test',
            event_type='MALWARE_DETECTION',
            occurred_at=timezone.now(),
        )
        self.alert = SecurityAlert.objects.create(
            tenant=self.tenant,
            event=self.event,
            title='Tenant A alert',
            severity='HIGH',
        )
        self.other_alert = SecurityAlert.objects.create(
            tenant=self.other_tenant,
            event=self.other_event,
            title='Tenant B alert',
            severity='HIGH',
        )
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.tenant_headers = {'HTTP_X_TENANT_ID': str(self.tenant.id)}

    def test_alert_list_is_scoped_to_active_tenant_membership(self):
        response = self.client.get('/api/v1/security-alerts/', **self.tenant_headers)

        self.assertEqual(response.status_code, 200)
        result_ids = {row['id'] for row in response.data['results']}
        self.assertIn(str(self.alert.id), result_ids)
        self.assertNotIn(str(self.other_alert.id), result_ids)

    def test_alert_mutation_requires_authentication(self):
        anonymous_client = APIClient()
        response = anonymous_client.patch(
            f'/api/v1/security-alerts/{self.alert.id}/',
            {'status': 'INVESTIGATING'},
            format='json',
            **self.tenant_headers,
        )

        self.assertEqual(response.status_code, 401)

    def test_cannot_update_alert_outside_active_tenant(self):
        response = self.client.patch(
            f'/api/v1/security-alerts/{self.other_alert.id}/',
            {'status': 'INVESTIGATING'},
            format='json',
            **self.tenant_headers,
        )

        self.assertEqual(response.status_code, 404)
        self.other_alert.refresh_from_db()
        self.assertEqual(self.other_alert.status, 'NEW')
