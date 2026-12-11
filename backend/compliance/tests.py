from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from agents.models import Agent
from assets.models import Asset, AssetCriticality, AssetType, Environment
from audits.models import AuditProject, AuditScope, AuditType
from findings.models import Finding, Vulnerability
from incidents.models import RemediationTask
from tenants.models import Tenant
from .models import ComplianceControl, ComplianceFramework


class AuditComplianceTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='AUDIT_TEST', name='Audit test')
        self.other = Tenant.objects.create(code='OTHER_AUDIT', name='Other')
        user = get_user_model().objects.create_user(email='auditor@example.test')
        TenantMembership.objects.create(tenant=self.tenant, user=user)
        TenantMembership.objects.create(tenant=self.other, user=user)
        self.client = APIClient()
        self.client.force_authenticate(user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)
        kind = AuditType.objects.create(name='Internal', code='INTERNAL')
        audit = AuditProject.objects.create(tenant=self.tenant, audit_type=kind, name='Endpoint audit')
        framework = ComplianceFramework.objects.get(code='SARMAT-ENDPOINT')
        self.context = {'audit': str(audit.id), 'framework': str(framework.id)}
        self.control = ComplianceControl.objects.get(framework_version__framework=framework, control_code='EP-01')
        asset_type = AssetType.objects.create(name='Endpoint', code='ENDPOINT')
        criticality = AssetCriticality.objects.create(name='Medium', code='MEDIUM', score=3)
        environment = Environment.objects.create(name='Test', code='TEST')
        vulnerability = Vulnerability.objects.create(title='Missing protection')
        self.findings = []
        for included in (True, False):
            asset = Asset.objects.create(
                tenant=self.tenant, asset_type=asset_type, environment=environment,
                criticality=criticality, name='Included asset' if included else 'Excluded asset',
            )
            AuditScope.objects.create(audit=audit, asset=asset, included=included)
            finding = Finding.objects.create(
                tenant=self.tenant, asset=asset, vulnerability=vulnerability,
                title='Included finding' if included else 'Excluded finding',
            )
            self.findings.append(finding)
            RemediationTask.objects.create(
                tenant=self.tenant, finding=finding, due_at=timezone.now() - timedelta(days=1),
                title='Overdue included' if included else 'Overdue excluded',
            )

    def test_evidence_report_snapshot_and_tenant_scope(self):
        url = '/api/v1/control-assessments/audit-review/'
        included, excluded = self.findings
        values = {**self.context, 'control': str(self.control.id), 'status': 'NON_COMPLIANT'}
        self.assertEqual(self.client.post(url, {**values, 'finding': str(excluded.id)}, format='json').status_code, 404)
        self.assertEqual(self.client.post(url, {**values, 'status': 'NOT_APPLICABLE'}, format='json').status_code, 400)
        self.assertEqual(self.client.post(url, {**values, 'finding': str(included.id)}, format='json').status_code, 201)
        agent = Agent.objects.create(
            tenant=self.tenant, name='Lab client', last_seen_at=timezone.now(),
            metadata={'health': {'endpoint_protection': {'real_time_protection': False}}},
        )
        self.assertEqual(self.client.post(url, {
            **values, 'agent': str(agent.id), 'asset': str(included.asset_id),
            'check': 'endpoint_protection', 'notes': '=1+1',
        }, format='json').status_code, 201)
        review = self.client.get(url, self.context)
        self.assertEqual(review.status_code, 200)
        self.assertEqual(len(review.data['controls'][0]['evidence']), 2)
        self.assertEqual(len(review.data['gaps']), 1)
        self.assertEqual([task['title'] for task in review.data['overdue']], ['Overdue included'])
        report = self.client.post('/api/v1/compliance-reports/generate/', self.context, format='json')
        self.assertEqual(report.status_code, 201)
        self.assertTrue(report.data['has_snapshot'])
        self.assertEqual(self.client.post(url, {
            **values, 'status': 'NOT_APPLICABLE', 'notes': 'Retired device',
        }, format='json').status_code, 201)
        download_url = f'/api/v1/compliance-reports/{report.data["id"]}/download/'
        csv = self.client.get(download_url).content.decode()
        for expected in ('NON_COMPLIANT', 'Lab client', 'Overdue included', "'=1+1"):
            self.assertIn(expected, csv)
        self.assertNotIn('Retired device', csv)
        self.assertNotIn('Overdue excluded', csv)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.other.id)
        self.assertEqual(self.client.get(download_url).status_code, 404)
        self.assertEqual(self.client.get(url, self.context).status_code, 404)
