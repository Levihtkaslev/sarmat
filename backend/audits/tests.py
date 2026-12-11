from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from assets.models import Asset, AssetAddress, AssetCriticality, AssetType, Environment
from tenants.models import Tenant
from scanners.models import ScannerEngine
from .models import AuditProject, AuditScope, AuditType, ScanJob, ScanProfile


class AuditCrudTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='AUDIT_CRUD', name='Audit CRUD')
        self.user = get_user_model().objects.create_user(
            email='audit-admin@example.com',
            password='test-password',
        )
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

    def test_default_audit_types_are_available_and_custom_types_support_crud(self):
        list_response = self.client.get('/api/v1/audit-types/')
        self.assertEqual(list_response.status_code, 200)
        items = list_response.data.get('results', list_response.data)
        self.assertTrue(any(item['code'] == 'WEB_APPLICATION' for item in items))

        create_response = self.client.post(
            '/api/v1/audit-types/',
            {'tenant': str(self.tenant.id), 'name': 'Internal Review', 'code': 'INTERNAL_REVIEW'},
            format='json',
        )
        self.assertEqual(create_response.status_code, 201)
        audit_type_id = create_response.data['id']

        update_response = self.client.patch(
            f'/api/v1/audit-types/{audit_type_id}/',
            {'name': 'Internal Security Review'},
            format='json',
        )
        self.assertEqual(update_response.status_code, 200)
        self.assertEqual(update_response.data['name'], 'Internal Security Review')

        delete_response = self.client.delete(f'/api/v1/audit-types/{audit_type_id}/')
        self.assertEqual(delete_response.status_code, 204)

    def test_audits_support_create_update_delete_and_are_tenant_scoped(self):
        audit_type = AuditType.objects.get(tenant=None, code='WEB_APPLICATION')
        create_response = self.client.post(
            '/api/v1/audits/',
            {
                'tenant': str(self.tenant.id),
                'audit_type': str(audit_type.id),
                'name': 'Initial audit',
                'status': 'DRAFT',
            },
            format='json',
        )
        self.assertEqual(create_response.status_code, 201)
        audit_id = create_response.data['id']

        update_response = self.client.patch(
            f'/api/v1/audits/{audit_id}/',
            {'name': 'Updated audit', 'status': 'IN_PROGRESS'},
            format='json',
        )
        self.assertEqual(update_response.status_code, 200)
        self.assertEqual(update_response.data['name'], 'Updated audit')
        self.assertEqual(update_response.data['status'], 'IN_PROGRESS')

        delete_response = self.client.delete(f'/api/v1/audits/{audit_id}/')
        self.assertEqual(delete_response.status_code, 204)
        self.assertFalse(AuditProject.objects.filter(id=audit_id).exists())


class ScopedScanWorkflowTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='SCAN_TEST', name='Scan Test')
        self.other_tenant = Tenant.objects.create(code='SCAN_OTHER', name='Other Scan Tenant')
        self.user = get_user_model().objects.create_user(
            email='scan-admin@example.com',
            password='test-password',
        )
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        asset_type = AssetType.objects.create(name='Server', code='SCAN_SERVER')
        criticality = AssetCriticality.objects.create(name='Medium', code='SCAN_MEDIUM', score=3)
        environment = Environment.objects.create(name='Test', code='SCAN_TEST')
        self.asset = Asset.objects.create(
            tenant=self.tenant,
            asset_type=asset_type,
            criticality=criticality,
            environment=environment,
            name='Scoped server',
        )
        AssetAddress.objects.create(
            asset=self.asset,
            address_type=AssetAddress.AddressType.IPV4,
            address='192.0.2.10',
        )
        self.audit_type = AuditType.objects.create(tenant=self.tenant, name='Network', code='SCAN_NETWORK')
        self.audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=self.audit_type,
            name='In-scope audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        AuditScope.objects.create(audit=self.audit, asset=self.asset, included=True)
        self.profile = ScanProfile.objects.create(
            name='Default Nmap scan',
            code='NMAP-DEFAULT',
            configuration={'ports': '1-1024'},
        )
        ScannerEngine.objects.create(tenant=None, code='NMAP', name='Nmap')
        ScannerEngine.objects.create(tenant=None, code='TRIVY', name='Trivy')

    def create_scan_job(self, audit_id=None):
        return self.client.post(
            '/api/v1/scan-jobs/',
            {
                'tenant': str(self.tenant.id),
                'audit': str(audit_id or self.audit.id),
                'profile': str(self.profile.id),
                'scan_type': 'NMAP',
            },
            format='json',
        )

    def test_scan_job_is_created_for_tenant_and_audit_scope(self):
        response = self.create_scan_job()

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data['status'], ScanJob.Status.QUEUED)
        self.assertEqual(response.data['configuration'], {'ports': '1-1024'})
        self.assertEqual(ScanJob.objects.filter(tenant=self.tenant).count(), 1)

    def test_scan_job_rejects_audit_without_included_assets(self):
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=self.audit_type,
            name='Empty audit',
            status=AuditProject.Status.IN_PROGRESS,
        )

        response = self.create_scan_job(audit.id)

        self.assertEqual(response.status_code, 403)
        self.assertFalse(ScanJob.objects.filter(audit=audit).exists())

    def test_scan_job_cannot_be_created_for_another_tenant_audit(self):
        other_type = AuditType.objects.create(tenant=self.other_tenant, name='Other', code='OTHER')
        other_audit = AuditProject.objects.create(
            tenant=self.other_tenant,
            audit_type=other_type,
            name='Other tenant audit',
            status=AuditProject.Status.IN_PROGRESS,
        )

        response = self.create_scan_job(other_audit.id)

        self.assertEqual(response.status_code, 403)
        self.assertFalse(ScanJob.objects.exists())

    def test_scanner_capabilities_hide_trivy_without_an_admin_configured_root(self):
        with override_settings(TRIVY_SCAN_ROOT=''):
            response = self.client.get('/api/v1/scan-jobs/capabilities/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['available_scan_types'], ['NMAP'])
        self.assertTrue(response.data['trivy_requires_configured_root'])

    def test_trivy_job_rejects_a_target_that_escapes_its_configured_root(self):
        profile = ScanProfile.objects.create(name='Filesystem scan', code='TRIVY-FILESYSTEM')
        with override_settings(TRIVY_SCAN_ROOT=r'C:\approved-scan-root'):
            response = self.client.post(
                '/api/v1/scan-jobs/',
                {
                    'tenant': str(self.tenant.id),
                    'audit': str(self.audit.id),
                    'profile': str(profile.id),
                    'scan_type': 'TRIVY',
                    'configuration': {'target': '..'},
                },
                format='json',
            )

        self.assertEqual(response.status_code, 403)
        self.assertFalse(ScanJob.objects.exists())

    def test_scan_can_execute_once_while_audit_remains_in_progress(self):
        create_response = self.create_scan_job()
        job_id = create_response.data['id']

        def finish_job(job):
            job.status = ScanJob.Status.COMPLETED
            job.save(update_fields=['status'])
            return 1

        with patch('scanners.service.execute_nmap_for_job', side_effect=finish_job) as execute_scan:
            response = self.client.post(f'/api/v1/scan-jobs/{job_id}/execute/', {}, format='json')
            duplicate_response = self.client.post(f'/api/v1/scan-jobs/{job_id}/execute/', {}, format='json')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['status'], ScanJob.Status.COMPLETED)
        self.assertEqual(response.data['findings_created'], 1)
        self.assertEqual(duplicate_response.status_code, 409)
        execute_scan.assert_called_once()
