from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from tenants.models import Tenant
from .models import Agent, AgentHeartbeat, AgentJob


class EndpointPolicyTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='POLICY', name='Policy test')
        other = Tenant.objects.create(code='OTHER', name='Other')
        users = get_user_model().objects
        self.admin = users.create_user(email='admin@example.test', is_staff=True)
        self.member = users.create_user(email='member@example.test')
        for user in (self.admin, self.member):
            TenantMembership.objects.create(tenant=self.tenant, user=user)
        TenantMembership.objects.create(tenant=other, user=self.admin)
        now = timezone.now()
        self.agent = Agent.objects.create(
            tenant=self.tenant, name='Workstation', status=Agent.Status.ACTIVE, last_seen_at=now,
        )
        self.heartbeat = AgentHeartbeat.objects.create(agent=self.agent, details={
            'endpoint_protection': {'antivirus_enabled': True, 'real_time_protection': False},
            'windows_posture': {'checked_at': (now - timedelta(hours=1)).isoformat(), 'updates': {'count': 0}},
        })
        self.other_agent = Agent.objects.create(tenant=other, name='Other device')
        self.client = APIClient()
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

    def test_policy_evaluates_reports_and_rejects_other_organization_devices(self):
        url = '/api/v1/endpoint-policies/'
        data = {'name': 'Windows baseline', 'agents': [str(self.agent.id)], 'checks': ['antivirus', 'real_time', 'updates']}
        self.client.force_authenticate(self.member)
        self.assertEqual(self.client.post(url, data, format='json').status_code, 403)
        self.client.force_authenticate(self.admin)
        self.assertEqual(self.client.post(url, {**data, 'agents': [str(self.other_agent.id)]}, format='json').status_code, 400)
        response = self.client.post(url, data, format='json')
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['agents'][0]['checks'], {'antivirus': 'MET', 'real_time': 'UNMET', 'updates': 'UNKNOWN'})
        self.assertEqual(response.data['agents'][0]['status'], 'UNMET')
        policy_url = f'{url}{response.data["id"]}/'
        self.assertEqual(self.client.put(policy_url, {**data, 'name': 'Edited baseline'}, format='json').status_code, 200)
        AgentHeartbeat.objects.filter(pk=self.heartbeat.pk).update(received_at=timezone.now() - timedelta(minutes=4))
        self.assertEqual(self.client.get(url).data['policies'][0]['agents'][0]['status'], 'UNKNOWN')

    def test_manual_response_requires_admin_approval_and_audits_result(self):
        url = '/api/v1/endpoint-responses/'
        self.client.force_authenticate(self.member)
        data = {'agent': str(self.agent.id), 'action': 'REVIEW_FIREWALL', 'tool': 'Internal endpoint console', 'reason': 'Review device policy'}
        self.assertEqual(self.client.post(url, {**data, 'agent': str(self.other_agent.id)}, format='json').status_code, 404)
        response = self.client.post(url, data, format='json')
        self.assertEqual(response.status_code, 201, response.data)
        transition = f'{url}{response.data["id"]}/transition/'
        approval = {'status': 'APPROVED', 'notes': 'Reviewed request'}
        result = {'status': 'SUCCEEDED', 'notes': 'Firewall reviewed', 'reference': 'Ticket #42'}
        self.assertEqual(self.client.post(transition, approval, format='json').status_code, 403)
        self.client.force_authenticate(self.admin)
        self.assertEqual(self.client.post(transition, result, format='json').status_code, 409)
        self.assertEqual(self.client.post(transition, approval, format='json').status_code, 200)
        response = self.client.post(transition, result, format='json')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual([entry['status'] for entry in response.data['history']], ['REQUESTED', 'APPROVED', 'SUCCEEDED'])
        self.assertEqual(response.data['history'][-1]['reference'], 'Ticket #42')
        self.assertFalse(AgentJob.objects.exists())
        self.assertEqual(self.client.post(transition, result, format='json').status_code, 409)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.other_agent.tenant_id)
        self.assertEqual(self.client.post(transition, approval, format='json').status_code, 404)
