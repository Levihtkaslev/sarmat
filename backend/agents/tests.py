import hashlib

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from tenants.models import Tenant
from accounts.models import TenantMembership
from siem.models import SecurityAlert, SecurityEvent
from .models import Agent, AgentHeartbeat, AgentJob


class AgentEnrollmentTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user(
            email='agent-admin@example.com',
            password='test-password',
        )
        self.tenant = Tenant.objects.create(code='AGENT_TEST', name='Agent Test')
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

    def test_enrollment_returns_one_time_token_and_stores_only_hash(self):
        response = self.client.post(
            '/api/v1/agents/',
            {'name': 'test-endpoint'},
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        token = response.data['agent_token']
        agent = Agent.objects.get(id=response.data['id'])
        self.assertEqual(agent.credential_hash, hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn('credential_hash', response.data)
        self.assertEqual(response['Cache-Control'], 'no-store')

    def test_agent_token_authenticates_heartbeat_and_revocation_blocks_it(self):
        agent, token = self.create_agent()
        heartbeat_payload = {
            'health_status': 'HEALTHY',
            'details': {
                'platform': 'Windows',
                'endpoint_protection': {'status': 'UNKNOWN'},
                'windows_posture': {'updates': {'count': 0}},
            },
        }

        invalid_response = self.agent_client(agent, 'incorrect-token').post(
            '/api/v1/agent-heartbeats/',
            heartbeat_payload,
            format='json',
        )
        self.assertEqual(invalid_response.status_code, 401)

        response = self.agent_client(agent, token).post(
            '/api/v1/agent-heartbeats/',
            heartbeat_payload,
            format='json',
        )
        self.assertEqual(response.status_code, 201)
        agent.refresh_from_db()
        self.assertEqual(agent.metadata['health'], heartbeat_payload['details'])
        self.assertEqual(AgentHeartbeat.objects.filter(agent=agent).count(), 1)
        dashboard_response = self.client.get(f'/api/v1/agents/{agent.id}/')
        self.assertEqual(dashboard_response.status_code, 200)
        self.assertEqual(dashboard_response.data['metadata']['health'], heartbeat_payload['details'])

        agent.status = Agent.Status.REVOKED
        agent.credential_hash = ''
        agent.save(update_fields=('status', 'credential_hash', 'updated_at'))
        response = self.agent_client(agent, token).post(
            '/api/v1/agent-heartbeats/',
            heartbeat_payload,
            format='json',
        )
        self.assertEqual(response.status_code, 401)

    def test_job_poll_returns_only_current_agent_jobs_with_payloads(self):
        agent, token = self.create_agent()
        other_agent, _ = self.create_agent(name='other-endpoint')
        own_job = AgentJob.objects.create(
            agent=agent,
            job_type='REMOTE_SESSION',
            payload={'session_id': 'session-123'},
            status=AgentJob.Status.ASSIGNED,
        )
        AgentJob.objects.create(
            agent=other_agent,
            job_type='REMOTE_SESSION',
            payload={'session_id': 'other-session'},
            status=AgentJob.Status.ASSIGNED,
        )
        AgentJob.objects.create(
            agent=agent,
            job_type='REMOTE_SESSION',
            payload={'session_id': 'completed-session'},
            status=AgentJob.Status.SUCCEEDED,
        )

        response = self.agent_client(agent, token).get('/api/v1/agent-jobs/poll/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual([job['id'] for job in response.data], [str(own_job.id)])
        self.assertEqual(response.data[0]['payload'], {'session_id': 'session-123'})

    def test_admin_can_only_enroll_for_active_tenant_membership(self):
        other_tenant = Tenant.objects.create(code='OTHER_TEST', name='Other Tenant')
        response = self.client.post(
            '/api/v1/agents/',
            {'name': 'wrong-tenant', 'tenant': str(other_tenant.id)},
            format='json',
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Agent.objects.exists())

    def test_endpoint_changes_create_alerts_once_and_record_recovery(self):
        agent, token = self.create_agent()
        other_agent, other_token = self.create_agent('other-endpoint')
        reporter = self.agent_client(agent, token)
        for real_time in (True, False, False, 'UNKNOWN', False, True, False):
            response = reporter.post('/api/v1/agent-heartbeats/', {
                'health_status': 'HEALTHY',
                'details': {'endpoint_protection': {'real_time_protection': real_time}},
            }, format='json')
            self.assertEqual(response.status_code, 201)

        self.assertEqual(SecurityAlert.objects.filter(tenant=self.tenant).count(), 2)
        self.assertEqual(SecurityEvent.objects.filter(event_type='ENDPOINT_PROTECTION_RESTORED').count(), 1)
        self.assertEqual(self.agent_client(other_agent, other_token).post('/api/v1/agent-heartbeats/', {
            'health_status': 'HEALTHY',
            'details': {'windows_posture': {'firewall': {'profiles': {'Public': 'False'}}}},
        }, format='json').status_code, 201)
        self.assertTrue(SecurityAlert.objects.filter(title='Public firewall disabled').exists())

        url = f'/api/v1/agents/{agent.id}/security-timeline/'
        timeline = self.client.get(url)
        self.assertEqual(timeline.status_code, 200)
        self.assertEqual(timeline.data['count'], 3)
        self.assertTrue(all(event['normalized_payload']['agent_id'] == str(agent.id) for event in timeline.data['results']))
        other_tenant = Tenant.objects.create(code='TIMELINE_OTHER', name='Other')
        TenantMembership.objects.create(tenant=other_tenant, user=self.user)
        self.assertEqual(self.client.get(url, HTTP_X_TENANT_ID=str(other_tenant.id)).status_code, 404)

    def create_agent(self, name='test-endpoint'):
        token = 'unit-test-agent-token'
        agent = Agent.objects.create(
            tenant=self.tenant,
            name=name,
            status=Agent.Status.ACTIVE,
            credential_hash=hashlib.sha256(token.encode()).hexdigest(),
        )
        return agent, token

    @staticmethod
    def agent_client(agent, token):
        client = APIClient()
        client.credentials(
            HTTP_X_AGENT_ID=str(agent.id),
            HTTP_X_AGENT_TOKEN=token,
        )
        return client
