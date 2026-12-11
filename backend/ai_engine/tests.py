import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from assets.models import Asset, AssetCriticality, AssetType, Environment
from findings.models import Finding, Vulnerability
from tenants.models import Tenant

from .models import AIAnalysisJob, AIModel, AIProvider, AIPromptTemplate


class AIAnalysisWorkflowTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='AI_TEST', name='AI Test')
        self.other_tenant = Tenant.objects.create(code='AI_OTHER', name='Other AI Tenant')
        self.user = get_user_model().objects.create_user(
            email='ai-user@example.com',
            password='test-password',
        )
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        asset_type = AssetType.objects.create(name='Server', code='AI_SERVER')
        criticality = AssetCriticality.objects.create(name='Medium', code='AI_MEDIUM', score=3)
        environment = Environment.objects.create(name='Test', code='AI_TEST')
        self.asset = Asset.objects.create(
            tenant=self.tenant,
            asset_type=asset_type,
            criticality=criticality,
            environment=environment,
            name='AI test server',
        )
        vulnerability = Vulnerability.objects.create(title='Open network service')
        self.finding = Finding.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            vulnerability=vulnerability,
            title='Open service on port 8080',
            description='A test service is listening.',
            severity='MEDIUM',
            normalized_data={'port': 8080, 'service': 'http'},
        )
        provider = AIProvider.objects.create(
            name='Local Ollama',
            provider_type='LOCAL',
            base_url='http://127.0.0.1:11434/api/chat',
        )
        self.model = AIModel.objects.create(
            provider=provider,
            name='Test model',
            model_identifier='qwen2.5:0.5b',
        )
        self.prompt = AIPromptTemplate.objects.create(
            name='Finding Analyst',
            purpose='FINDING_ANALYSIS',
            template='Explain the verified finding using only evidence.',
        )

    def test_analysis_uses_local_model_and_creates_reviewable_recommendation(self):
        model_output = {
            'summary': 'A service is listening on port 8080.',
            'recommendation': 'Confirm the service is required and restrict access if not.',
            'rationale': 'The supplied scan evidence reports an HTTP service on port 8080.',
        }

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self):
                return json.dumps({
                    'message': {'content': json.dumps(model_output)},
                    'prompt_eval_count': 10,
                    'eval_count': 20,
                }).encode('utf-8')

        create_response = self.client.post(
            '/api/v1/ai-analysis-jobs/',
            {
                'tenant': str(self.tenant.id),
                'finding': str(self.finding.id),
                'model': str(self.model.id),
                'prompt_template': str(self.prompt.id),
                'evidence_snapshot': {'untrusted': 'client evidence'},
            },
            format='json',
        )
        self.assertEqual(create_response.status_code, 201)
        self.assertEqual(create_response.data['evidence_snapshot']['finding_id'], str(self.finding.id))
        self.assertNotIn('untrusted', create_response.data['evidence_snapshot'])

        with patch('ai_engine.views.urllib.request.urlopen', return_value=FakeResponse()):
            execute_response = self.client.post(
                f"/api/v1/ai-analysis-jobs/{create_response.data['id']}/execute/",
                {},
                format='json',
            )

        self.assertEqual(execute_response.status_code, 200)
        self.assertEqual(execute_response.data['status'], AIAnalysisJob.Status.COMPLETED)
        self.assertEqual(execute_response.data['output']['summary'], model_output['summary'])
        self.assertEqual(len(execute_response.data['recommendations']), 1)
        recommendation = execute_response.data['recommendations'][0]
        self.assertTrue(recommendation['requires_approval'])
        self.assertIsNone(recommendation['approved'])

        approval_response = self.client.post(
            f"/api/v1/ai-recommendations/{recommendation['id']}/approve/",
            {},
            format='json',
        )
        self.assertEqual(approval_response.status_code, 200)
        self.assertTrue(approval_response.data['approved'])
        self.assertEqual(str(approval_response.data['approved_by']), str(self.user.id))

    def test_analysis_rejects_a_finding_from_another_tenant(self):
        other_asset = Asset.objects.create(
            tenant=self.other_tenant,
            asset_type=self.asset.asset_type,
            criticality=self.asset.criticality,
            environment=self.asset.environment,
            name='Other tenant server',
        )
        other_finding = Finding.objects.create(
            tenant=self.other_tenant,
            asset=other_asset,
            vulnerability=self.finding.vulnerability,
            title='Other tenant finding',
        )

        response = self.client.post(
            '/api/v1/ai-analysis-jobs/',
            {
                'tenant': str(self.tenant.id),
                'finding': str(other_finding.id),
                'model': str(self.model.id),
                'prompt_template': str(self.prompt.id),
            },
            format='json',
        )

        self.assertEqual(response.status_code, 403)
        self.assertFalse(AIAnalysisJob.objects.exists())
