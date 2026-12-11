from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from assets.models import Asset, AssetCriticality, AssetType, Environment
from findings.models import Finding, Vulnerability
from tenants.models import Tenant

from .models import RemediationHistory, RemediationVerification


class RemediationWorkflowTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user(email='remediator@example.test')
        self.outsider = get_user_model().objects.create_user(email='other@example.test')
        self.tenant = Tenant.objects.create(code='REMEDIATION', name='Remediation')
        self.other_tenant = Tenant.objects.create(code='OTHER', name='Other')
        TenantMembership.objects.create(tenant=self.tenant, user=self.user)
        TenantMembership.objects.create(tenant=self.other_tenant, user=self.outsider)
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)
        asset_type = AssetType.objects.create(name='Website', code='WEBSITE')
        criticality = AssetCriticality.objects.create(name='Medium', code='MEDIUM', score=3)
        environment = Environment.objects.create(name='Test', code='TEST')
        vulnerability = Vulnerability.objects.create(title='Missing header')
        self.findings = []
        for tenant in (self.tenant, self.other_tenant):
            asset = Asset.objects.create(
                tenant=tenant, asset_type=asset_type, criticality=criticality,
                environment=environment, name='Test site',
            )
            self.findings.append(Finding.objects.create(
                tenant=tenant, asset=asset, vulnerability=vulnerability, title=vulnerability.title,
            ))

    def test_task_moves_through_failed_and_successful_verification(self):
        response = self.client.post('/api/v1/remediation-tasks/', {
            'title': 'Add missing header',
            'finding': str(self.findings[0].id),
            'assigned_to': str(self.user.id),
            'due_at': '2027-01-01T00:00:00Z',
        }, format='json')
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['assignee_email'], self.user.email)
        task_id = response.data['id']
        url = f'/api/v1/remediation-tasks/{task_id}/'
        self.assertEqual(self.client.patch(url, {'status': 'COMPLETED'}, format='json').status_code, 400)
        self.assertEqual(self.client.post(f'{url}verify/', {'is_verified': True}, format='json').status_code, 409)
        for verified, expected_status in ((False, 'IN_PROGRESS'), (True, 'COMPLETED')):
            self.assertEqual(self.client.patch(url, {'status': 'VERIFYING'}, format='json').status_code, 200)
            self.assertEqual(self.client.post(f'{url}verify/', {
                'is_verified': verified,
            }, format='json').status_code, 400)
            response = self.client.post(f'{url}verify/', {
                'is_verified': verified, 'evidence_reference': 'Internal ticket #42',
            }, format='json')
            self.assertEqual(response.status_code, 200, response.data)
            self.assertEqual(response.data['status'], expected_status)
            self.assertEqual(bool(response.data['completed_at']), verified)
        self.assertEqual(RemediationVerification.objects.filter(task_id=task_id, verifier=self.user).count(), 2)
        self.assertEqual(RemediationHistory.objects.filter(task_id=task_id).count(), 5)
        self.assertEqual(self.client.patch(url, {'status': 'OPEN'}, format='json').status_code, 400)

    def test_tasks_and_assignees_are_organization_scoped(self):
        url = '/api/v1/remediation-tasks/'
        data = {'title': 'Fix finding', 'finding': str(self.findings[0].id)}
        self.assertEqual(self.client.post(url, {**data, 'finding': str(self.findings[1].id)}, format='json').status_code, 400)
        self.assertEqual(self.client.post(url, {**data, 'assigned_to': str(self.outsider.id)}, format='json').status_code, 400)
        self.assertEqual(len(self.client.get(f'{url}assignees/').data), 1)
        task = self.client.post(url, data, format='json').data
        self.client.force_authenticate(self.outsider)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.other_tenant.id)
        self.assertEqual(self.client.get(f'{url}{task["id"]}/').status_code, 404)
        self.assertEqual(self.client.get('/api/v1/remediation-history/').data['count'], 0)
