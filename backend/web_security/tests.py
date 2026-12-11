import json
import socket
from datetime import timedelta
from unittest.mock import Mock, patch
from urllib.parse import urlsplit
from urllib.request import Request

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.utils import timezone
from kombu.exceptions import OperationalError
from rest_framework.test import APIClient

from accounts.models import TenantMembership
from assets.models import Asset, AssetCriticality, AssetType, Environment
from audits.models import AuditProject, AuditScope, AuditType, ScanProfile
from findings.models import Finding
from scanners.service import CHECKLIST_RULE_IDS
from scanners.tasks import execute_web_assessment
from tenants.models import Tenant
from .api_discovery import (
    APIEndpointDiscoveryError,
    _SameOriginRedirects,
    _classify_browser_request,
)
from .models import APIEndpoint, DomainOwnershipVerification, WebAssessment, WebTarget
from .public_info import (
    PublicInfoError,
    _homepage_metadata,
    _network_error_detail,
    _request_public_once,
    _request_public_url,
    _resolve_public_addresses,
    collect_public_info,
    known_subdomain_source,
    _security_indicator_summary,
    _subdomain_summary,
)


class WebTargetWorkflowTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='WEB_TEST', name='Web Test')
        self.other_tenant = Tenant.objects.create(code='WEB_OTHER', name='Other Web Tenant')
        self.user = get_user_model().objects.create_user(
            email='web-admin@example.com',
            password='test-password',
        )
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        self.asset_type = AssetType.objects.create(name='Website', code='WEBSITE')
        self.criticality = AssetCriticality.objects.create(name='Medium', code='MEDIUM', score=3)
        self.environment = Environment.objects.create(name='Test', code='TEST')
        self.asset = self.create_asset(self.tenant, 'Authorized site')
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

    def test_offline_html_review_saves_five_findings_without_network_access(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Review audit', code='STATIC')
        audit = AuditProject.objects.create(tenant=self.tenant, audit_type=audit_type, name='HTML review')
        target = WebTarget.objects.create(
            tenant=self.tenant, asset=self.asset, target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test', is_active=False,
        )
        AuditScope.objects.create(audit=audit, asset=self.asset, included=True)

        def submit():
            return self.client.post('/api/v1/web-assessments/review-html/', {
                'target': str(target.id), 'audit': str(audit.id),
                'pages': [
                    SimpleUploadedFile('login.html', b'<form action="http://example.test"><input type="password"></form><script src="http://static.example.test/site.js"></script>'),
                    SimpleUploadedFile('help.html', b'<script src="https://static.example.test/help.js"></script>'),
                ],
            }, format='multipart')

        with (
            patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue,
            patch('scanners.service.urllib.request.build_opener') as opener,
        ):
            response = submit()
            duplicate = submit()
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(duplicate.status_code, 200, duplicate.data)
        self.assertEqual(duplicate.data['assessment']['id'], response.data['assessment']['id'])
        self.assertEqual(response.data['assessment']['status'], WebAssessment.Status.COMPLETED)
        self.assertEqual(response.data['assessment']['configuration']['findings_created'], 5)
        self.assertEqual(response.data['assessment']['configuration']['coverage']['reviewed_files'], ['help.html', 'login.html'])
        self.assertEqual(Finding.objects.filter(normalized_data__source_file='login.html').count(), 4)
        self.assertEqual(Finding.objects.filter(normalized_data__source_file='help.html').count(), 1)
        enqueue.assert_not_called()
        opener.assert_not_called()

    def test_import_zap_report_validates_scope_and_deduplicates(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Import audit', code='IMPORT')
        audit = AuditProject.objects.create(tenant=self.tenant, audit_type=audit_type, name='Report review')
        target = WebTarget.objects.create(
            tenant=self.tenant, asset=self.asset, target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test', is_active=False,
        )
        report = b'''<OWASPZAPReport><site name="https://example.test"><alerts>
          <alertitem><name>Missing header</name><riskcode>1</riskcode><cweid>693</cweid>
            <instances><instance><uri>https://example.test/one</uri><method>GET</method></instance></instances>
          </alertitem>
          <alertitem><alert>Cookie setting</alert><riskcode>2</riskcode>
            <instances><instance><uri>https://example.test/two</uri></instance></instances>
          </alertitem>
        </alerts></site></OWASPZAPReport>'''

        def upload(content):
            return self.client.post('/api/v1/web-assessments/import-report/', {
                'audit': str(audit.id), 'target': str(target.id),
                'report': SimpleUploadedFile('zap.xml', content, content_type='application/xml'),
            }, format='multipart')

        self.assertEqual(upload(report).status_code, 403)
        AuditScope.objects.create(audit=audit, asset=self.asset, included=True)
        self.assertEqual(upload(b'<broken').status_code, 400)
        self.assertEqual(upload(b'<!DOCTYPE report>' + report).status_code, 400)
        self.assertEqual(upload(report.replace(b'example.test/two', b'outside.test/two')).status_code, 400)
        self.assertFalse(WebAssessment.objects.exists())
        self.assertFalse(Finding.objects.exists())
        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            first = upload(report)
            second = upload(report)
            enqueue.assert_not_called()
        self.assertEqual(first.status_code, 201, first.data)
        self.assertEqual(second.status_code, 200, second.data)
        self.assertEqual(first.data['assessment']['id'], second.data['assessment']['id'])
        self.assertEqual(first.data['assessment']['status'], 'COMPLETED')
        self.assertEqual(first.data['assessment']['configuration']['coverage']['alerted_url_count'], 2)
        self.assertCountEqual(Finding.objects.values_list('title', flat=True), ['Missing header', 'Cookie setting'])
        findings = self.client.get(f'/api/v1/web-assessments/{first.data["assessment"]["id"]}/findings/')
        self.assertEqual(len(findings.data), 2)
        self.assertEqual(APIClient().get(f'/api/v1/findings/{findings.data[0]["id"]}/').status_code, 404)
        other_target = WebTarget.objects.create(
            tenant=self.other_tenant, asset=self.create_asset(self.other_tenant, 'Other'),
            target_type=WebTarget.TargetType.WEBSITE, base_url='https://other.test',
        )
        denied = self.client.post('/api/v1/web-assessments/import-report/', {
            'audit': str(audit.id), 'target': str(other_target.id),
            'report': SimpleUploadedFile('zap.xml', report),
        }, format='multipart')
        self.assertEqual(denied.status_code, 404)

    def test_target_can_be_added_and_is_linked_to_the_selected_asset(self):
        response = self.client.post(
            '/api/v1/web-targets/',
            {
                'tenant': str(self.tenant.id),
                'asset': str(self.asset.id),
                'target_type': 'WEBSITE',
                'base_url': 'https://example.test',
                'authentication_required': False,
            },
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data['base_url'], 'https://example.test')
        self.assertEqual(str(response.data['asset']), str(self.asset.id))
        self.assertEqual(WebTarget.objects.filter(tenant=self.tenant).count(), 1)

    def test_target_creation_rejects_cross_tenant_assets(self):
        other_asset = self.create_asset(self.other_tenant, 'Other tenant site')

        response = self.client.post(
            '/api/v1/web-targets/',
            {
                'tenant': str(self.tenant.id),
                'asset': str(other_asset.id),
                'target_type': 'WEBSITE',
                'base_url': 'https://example.test',
            },
            format='json',
        )

        self.assertEqual(response.status_code, 403)
        self.assertFalse(WebTarget.objects.exists())

    def test_target_creation_requires_active_tenant_membership(self):
        client = APIClient()
        client.force_authenticate(get_user_model().objects.create_user(
            email='unaffiliated@example.com',
            password='test-password',
        ))
        client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)

        response = client.post(
            '/api/v1/web-targets/',
            {
                'tenant': str(self.tenant.id),
                'asset': str(self.asset.id),
                'target_type': 'WEBSITE',
                'base_url': 'https://example.test',
            },
            format='json',
        )

        self.assertEqual(response.status_code, 403)

    def test_public_info_is_scoped_to_the_registered_tenant_target(self):
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        with patch('web_security.views.collect_public_info', return_value={'http_status': 200}) as collect:
            response = self.client.get(f'/api/v1/web-targets/{target.id}/public-info/')
        self.assertEqual(response.status_code, 200)
        collect.assert_called_once_with(target, None)

        other_target = WebTarget.objects.create(
            tenant=self.other_tenant,
            asset=self.create_asset(self.other_tenant, 'Other target'),
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://other.test',
        )
        with patch('web_security.views.collect_public_info') as collect:
            response = self.client.get(f'/api/v1/web-targets/{other_target.id}/public-info/')
        self.assertEqual(response.status_code, 404)
        collect.assert_not_called()

    def test_public_info_only_accepts_endpoint_registered_to_the_requested_target(self):
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.API,
            base_url='https://api.example.test',
        )
        other_target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.API,
            base_url='https://other.example.test',
        )
        endpoint = APIEndpoint.objects.create(
            tenant=self.tenant, target=other_target, method='GET', path='/users',
        )
        with patch('web_security.views.collect_public_info') as collect:
            response = self.client.get(
                f'/api/v1/web-targets/{target.id}/public-info/',
                {'endpoint_id': str(endpoint.id)},
            )
        self.assertEqual(response.status_code, 404)
        collect.assert_not_called()

    def test_subdomain_info_requires_a_registered_or_cached_same_domain_hostname(self):
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://www.example.test',
        )
        DomainOwnershipVerification.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            domain='example.test',
            token='',
            discovered_hostnames=['api.example.test'],
            last_discovered_at=timezone.now(),
        )
        self.assertEqual(
            known_subdomain_source(target, 'API.EXAMPLE.TEST.'),
            ('api.example.test', 'certificate_transparency'),
        )
        self.assertIsNone(known_subdomain_source(target, 'api.other.test'))

        with patch('web_security.views.collect_public_info', return_value={'http_status': 200}) as collect:
            response = self.client.get(
                f'/api/v1/web-targets/{target.id}/public-info/',
                {'subdomain_hostname': 'api.example.test'},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['subdomain_lookup']['source'], 'certificate_transparency')
        inspected_target = collect.call_args.args[0]
        self.assertEqual(inspected_target.base_url, 'https://api.example.test/')

        with patch('web_security.views.collect_public_info') as collect:
            denied = self.client.get(
                f'/api/v1/web-targets/{target.id}/public-info/',
                {'subdomain_hostname': 'api.other.test'},
            )
        self.assertEqual(denied.status_code, 404)
        collect.assert_not_called()


    def test_assessment_api_rejects_client_supplied_execution_state_and_coverage(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Web', code='WEB_EVIDENCE')
        audit = AuditProject.objects.create(tenant=self.tenant, audit_type=audit_type, name='Evidence audit')
        profile = ScanProfile.objects.create(name='Web baseline', code='WEB_EVIDENCE')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        payload = {
            'tenant': str(self.tenant.id),
            'audit': str(audit.id),
            'target': str(target.id),
            'profile': str(profile.id),
        }

        forged_status = self.client.post(
            '/api/v1/web-assessments/',
            {**payload, 'status': WebAssessment.Status.COMPLETED, 'configuration': {'scanner': 'ZAP'}},
            format='json',
        )
        self.assertEqual(forged_status.status_code, 400)
        self.assertIn('status', forged_status.data)

        forged_coverage = self.client.post(
            '/api/v1/web-assessments/',
            {
                **payload,
                'configuration': {
                    'scanner': 'ZAP',
                    'coverage': {'rule_results': {'INJ-01': {'status': 'No issue found'}}},
                    'findings_created': 0,
                },
            },
            format='json',
        )
        self.assertEqual(forged_coverage.status_code, 400)
        self.assertIn('configuration', forged_coverage.data)
        self.assertFalse(WebAssessment.objects.exists())

        created = self.client.post(
            '/api/v1/web-assessments/',
            {**payload, 'configuration': {'scanner': 'ZAP'}},
            format='json',
        )
        self.assertEqual(created.status_code, 201, created.data)
        self.assertEqual(created.data['status'], WebAssessment.Status.QUEUED)
        self.assertEqual(created.data['configuration'], {'scanner': 'ZAP'})

        endpoint = APIEndpoint.objects.create(
            tenant=self.tenant,
            target=target,
            method='GET',
            path='/api/health/',
        )
        endpoint_check = self.client.post(
            '/api/v1/web-assessments/',
            {
                **payload,
                'configuration': {
                    'scanner': 'API_ENDPOINT_CHECK',
                    'api_endpoint': str(endpoint.id),
                },
            },
            format='json',
        )
        self.assertEqual(endpoint_check.status_code, 201, endpoint_check.data)
        self.assertEqual(
            endpoint_check.data['configuration']['api_endpoint'],
            str(endpoint.id),
        )

        homepage_check = self.client.post(
            '/api/v1/web-assessments/',
            {
                **payload,
                'configuration': {
                    'scanner': 'API_ENDPOINT_CHECK',
                    'homepage_method': 'HEAD',
                },
            },
            format='json',
        )
        self.assertEqual(homepage_check.status_code, 201, homepage_check.data)
        self.assertEqual(homepage_check.data['configuration']['homepage_method'], 'HEAD')

        safe_review = self.client.post(
            '/api/v1/web-assessments/',
            {
                **payload,
                'configuration': {
                    'scanner': 'SAFE_WEB_CHECK',
                    'homepage_method': 'GET',
                },
            },
            format='json',
        )
        self.assertEqual(safe_review.status_code, 201, safe_review.data)
        self.assertEqual(safe_review.data['configuration']['scanner'], 'SAFE_WEB_CHECK')

        invalid_safe_review = self.client.post(
            '/api/v1/web-assessments/',
            {
                **payload,
                'configuration': {
                    'scanner': 'SAFE_WEB_CHECK',
                    'homepage_method': 'HEAD',
                },
            },
            format='json',
        )
        self.assertEqual(invalid_safe_review.status_code, 400)
        self.assertIn('configuration', invalid_safe_review.data)

        update = self.client.patch(
            f'/api/v1/web-assessments/{created.data["id"]}/',
            {
                'status': WebAssessment.Status.COMPLETED,
                'configuration': {
                    'scanner': 'ZAP',
                    'coverage': {'rule_results': {'INJ-01': {'status': 'No issue found'}}},
                },
            },
            format='json',
        )
        self.assertEqual(update.status_code, 400)
        assessment = WebAssessment.objects.get(pk=created.data['id'])
        self.assertEqual(assessment.status, WebAssessment.Status.QUEUED)
        self.assertEqual(assessment.configuration, {'scanner': 'ZAP'})

    def test_assessment_cannot_run_until_its_target_asset_is_in_audit_scope(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Web', code='WEB')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='Authorized audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        profile = ScanProfile.objects.create(name='Web baseline', code='WEB_BASELINE')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
        )

        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )

        self.assertEqual(response.status_code, 403)
        enqueue.assert_not_called()
        self.assertFalse(AuditScope.objects.filter(audit=audit, asset=self.asset, included=True).exists())
        assessment.refresh_from_db()
        self.assertEqual(assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('audit scope', assessment.configuration['error'])

    def test_member_can_add_asset_to_audit_scope_and_run_assessment(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Web', code='WEB')
        audit_response = self.client.post(
            '/api/v1/audits/',
            {
                'tenant': str(self.tenant.id),
                'audit_type': str(audit_type.id),
                'name': 'In-scope web audit',
                'status': 'IN_PROGRESS',
            },
            format='json',
        )
        self.assertEqual(audit_response.status_code, 201)
        audit_id = audit_response.data['id']

        scope_response = self.client.post(
            '/api/v1/audit-scopes/',
            {'audit': audit_id, 'asset': str(self.asset.id), 'included': True},
            format='json',
        )
        self.assertEqual(scope_response.status_code, 201)

        profile = ScanProfile.objects.create(name='Web baseline', code='WEB_BASELINE')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit_id=audit_id,
            target=target,
            profile=profile,
        )
        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.data['status'], WebAssessment.Status.QUEUED)
        self.assertEqual(response.data['configuration']['progress']['phase'], 'queued')
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs['args'], [str(assessment.id)])
        assessment.refresh_from_db()
        self.assertEqual(assessment.configuration['task_id'], enqueue.call_args.kwargs['task_id'])
        task_id = enqueue.call_args.kwargs['task_id']

        def finish_assessment(queued_assessment):
            WebAssessment.objects.filter(
                pk=queued_assessment.pk,
                status=WebAssessment.Status.RUNNING,
            ).update(
                status=WebAssessment.Status.COMPLETED,
                configuration={**queued_assessment.configuration, 'findings_created': 2},
            )
            return 2

        with patch('scanners.service.execute_zap_for_assessment', side_effect=finish_assessment) as execute_scan:
            task_result = execute_web_assessment.apply(args=[str(assessment.id)], task_id=task_id)

        self.assertTrue(task_result.successful())
        self.assertEqual(task_result.get()['findings_created'], 2)
        execute_scan.assert_called_once()
        assessment.refresh_from_db()
        self.assertEqual(assessment.status, WebAssessment.Status.COMPLETED)

    def test_worker_unavailable_marks_assessment_failed_and_returns_service_unavailable(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Web', code='WEB_BROKER')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='Broker failure audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        AuditScope.objects.create(audit=audit, asset=self.asset, included=True)
        profile = ScanProfile.objects.create(name='Web baseline', code='WEB_BROKER')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
        )

        with self.assertLogs('web_security.views', level='ERROR'), patch(
            'scanners.tasks.execute_web_assessment.apply_async',
            side_effect=OperationalError('broker unavailable'),
        ):
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )

        self.assertEqual(response.status_code, 503)
        assessment.refresh_from_db()
        self.assertEqual(assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('background broker is unavailable', assessment.configuration['error'])

    def test_worker_revalidates_scope_before_running_zap(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Web', code='WEB_REVALIDATE')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='Scope revalidation audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        scope = AuditScope.objects.create(audit=audit, asset=self.asset, included=True)
        profile = ScanProfile.objects.create(name='Web baseline', code='WEB_REVALIDATE')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
        )
        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )
        self.assertEqual(response.status_code, 202)
        scope.included = False
        scope.save(update_fields=['included'])

        task_id = enqueue.call_args.kwargs['task_id']
        with patch('scanners.service.execute_zap_for_assessment') as execute_scan:
            task_result = execute_web_assessment.apply(
                args=[str(assessment.id)],
                task_id=task_id,
            )

        self.assertTrue(task_result.successful())
        execute_scan.assert_not_called()
        assessment.refresh_from_db()
        self.assertEqual(assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('no longer included', assessment.configuration['error'])

    def test_api_endpoint_check_uses_registered_path_and_safe_method(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='API', code='WEB_API')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='API endpoint audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        AuditScope.objects.create(audit=audit, asset=self.asset, included=True)
        profile = ScanProfile.objects.create(name='Web baseline', code='ZAP-QUICK')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.API,
            base_url='https://example.test',
        )
        endpoint = APIEndpoint.objects.create(
            tenant=self.tenant,
            target=target,
            method='POST',
            path='/api/v1/items',
            requires_authentication=False,
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            configuration={'scanner': 'API_ENDPOINT_CHECK', 'api_endpoint': str(endpoint.id)},
        )

        class FakeResponse:
            status = 200
            headers = {'content-type': 'application/json', 'x-content-type-options': 'nosniff'}

            def read(self, size):
                return b'<script src="/@vite/client"></script><script src="http://static.example.test/app.js"></script>'[:size]

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

        class FakeOpener:
            def __init__(self):
                self.request = None

            def open(self, request, timeout):
                self.request = request
                self.timeout = timeout
                return FakeResponse()

        opener = FakeOpener()
        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )

        self.assertEqual(response.status_code, 202)
        task_id = enqueue.call_args.kwargs['task_id']
        with patch('scanners.service.urllib.request.build_opener', return_value=opener):
            task_result = execute_web_assessment.apply(
                args=[str(assessment.id)],
                task_id=task_id,
            )

        self.assertTrue(task_result.successful())
        self.assertEqual(opener.request.full_url, 'https://example.test/api/v1/items')
        self.assertEqual(opener.request.get_method(), 'OPTIONS')
        assessment.refresh_from_db()
        self.assertEqual(assessment.configuration['requested_method'], 'POST')
        self.assertEqual(assessment.configuration['tested_method'], 'OPTIONS')
        self.assertEqual(assessment.configuration['http_status'], 200)
        self.assertEqual(assessment.configuration['findings_created'], 1)
        self.assertTrue(assessment.configuration['observations'])
        self.assertIn('x-content-type-options', assessment.configuration['response_headers'])
        self.assertEqual(assessment.status, WebAssessment.Status.COMPLETED)
        self.assertFalse(assessment.configuration['coverage']['response_body_inspected'])
        findings = Finding.objects.filter(tenant=self.tenant, asset=self.asset)
        self.assertEqual(findings.count(), 1)
        self.assertSetEqual(
            set(findings.values_list('title', flat=True)),
            {
                'Missing Strict-Transport-Security header',
            },
        )
        self.assertTrue(all(finding.normalized_data['assessment_id'] == str(assessment.id) for finding in findings))

        assessment_findings_response = self.client.get(f'/api/v1/web-assessments/{assessment.id}/findings/')
        self.assertEqual(assessment_findings_response.status_code, 200)
        self.assertEqual(len(assessment_findings_response.data), 1)

        vulnerability_list_response = self.client.get('/api/v1/findings/')
        self.assertEqual(vulnerability_list_response.status_code, 200)
        vulnerability_rows = vulnerability_list_response.data['results']
        self.assertEqual(len(vulnerability_rows), 1)
        homepage = WebAssessment.objects.create(
            tenant=self.tenant, audit=audit, target=target, profile=profile,
            configuration={'scanner': 'API_ENDPOINT_CHECK', 'homepage_method': 'HEAD'},
        )
        with (
            patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue,
            patch('scanners.service.urllib.request.build_opener', return_value=opener),
        ):
            response = self.client.post(f'/api/v1/web-assessments/{homepage.id}/execute/', {}, format='json')
        self.assertEqual(response.status_code, 200)
        enqueue.assert_not_called()
        homepage.refresh_from_db()
        self.assertEqual(homepage.status, WebAssessment.Status.COMPLETED)
        self.assertEqual(homepage.configuration['findings_created'], 1)
        self.assertEqual(opener.request.get_method(), 'HEAD')
        self.assertEqual(opener.request.full_url, 'https://example.test/')
        self.assertNotIn('api_endpoint', homepage.configuration)

        FakeResponse.status = 301
        FakeResponse.headers = {'content-type': 'text/html', 'x-content-type-options': 'nosniff'}
        redirect = WebAssessment.objects.create(
            tenant=self.tenant, audit=audit, target=target, profile=profile,
            configuration={'scanner': 'API_ENDPOINT_CHECK', 'homepage_method': 'GET'},
        )
        with patch('scanners.service.urllib.request.build_opener', return_value=opener):
            response = self.client.post(f'/api/v1/web-assessments/{redirect.id}/execute/', {}, format='json')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['configuration']['http_status'], 301)
        self.assertEqual(response.data['configuration']['findings_created'], 1)
        self.assertTrue(any('redirect' in note for note in response.data['configuration']['observations']))
        rule_results = response.data['configuration']['coverage']['rule_results']
        self.assertEqual(rule_results['HDR-02']['status'], 'Finding recorded')
        self.assertEqual(rule_results['HDR-03']['status'], 'Not tested')
        self.assertEqual(rule_results['HDR-04']['status'], 'Passed')
        self.assertEqual(rule_results['SESS-02']['status'], 'Not tested')
        self.assertEqual(rule_results['API-04']['status'], 'Not tested')
        FakeResponse.status = 200
        FakeResponse.headers['set-cookie'] = 'fixture=secret-value; HttpOnly'
        html_assessment = WebAssessment.objects.create(
            tenant=self.tenant, audit=audit, target=target, profile=profile,
            configuration={'scanner': 'API_ENDPOINT_CHECK', 'homepage_method': 'GET'},
        )
        with patch('scanners.service.urllib.request.build_opener', return_value=opener):
            response = self.client.post(f'/api/v1/web-assessments/{html_assessment.id}/execute/', {}, format='json')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data['configuration']['coverage']['response_body_inspected'])
        self.assertEqual(response.data['configuration']['coverage']['rule_results']['HDR-05']['status'], 'Finding recorded')
        self.assertEqual(response.data['configuration']['coverage']['rule_results']['SESS-02']['status'], 'Finding recorded')
        self.assertEqual(response.data['configuration']['coverage']['rule_results']['CFG-01']['status'], 'Finding recorded')
        self.assertNotIn('secret-value', str(response.data))
        result_titles = set(Finding.objects.filter(
            normalized_data__assessment_id=str(html_assessment.id),
        ).values_list('title', flat=True))
        self.assertTrue({
            'Missing Content-Security-Policy header',
            'Insecure resource URLs on HTTPS page',
            'External scripts without subresource integrity',
            'Vite development frontend exposed',
            'Set-Cookie without Secure flag',
        }.issubset(result_titles))

    def test_safe_web_review_records_all_47_rule_outcomes_without_running_zap(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='Passive web review', code=AuditType.PASSIVE_WEB_REVIEW)
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='Safe website review',
            status=AuditProject.Status.IN_PROGRESS,
        )
        AuditScope.objects.create(audit=audit, asset=self.asset, included=True)
        profile = ScanProfile.objects.create(name='Web baseline', code='SAFE_WEB')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test/contact-us/',
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            configuration={'scanner': 'SAFE_WEB_CHECK', 'homepage_method': 'GET'},
        )
        active_scan = WebAssessment.objects.create(
            tenant=self.tenant, audit=audit, target=target, profile=profile, configuration={'scanner': 'ZAP'},
        )
        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            denied = self.client.post(f'/api/v1/web-assessments/{active_scan.id}/execute/', {}, format='json')
            enqueue.assert_not_called()
        self.assertEqual(denied.status_code, 403)

        class FakeResponse:
            status = 200
            headers = {
                'content-type': 'text/html',
                'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
                'strict-transport-security': 'max-age=31536000',
                'x-content-type-options': 'nosniff',
                'referrer-policy': 'strict-origin-when-cross-origin',
                'x-frame-options': 'DENY',
            }

            def read(self, size):
                return b'<!doctype html><html><body>Portfolio</body></html>'[:size]

            def geturl(self):
                return 'https://www.example.test/contact-us/'

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

        class FakeOpener:
            def open(self, request, timeout):
                self.request = request
                self.timeout = timeout
                return FakeResponse()

        opener = FakeOpener()
        with (
            patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue,
            patch('scanners.service.urllib.request.build_opener', return_value=opener),
            patch('scanners.service.execute_zap_for_assessment') as execute_zap,
        ):
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )

        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data['status'], WebAssessment.Status.COMPLETED)
        enqueue.assert_not_called()
        execute_zap.assert_not_called()
        self.assertEqual(opener.request.full_url, 'https://example.test/contact-us/')
        assessment.refresh_from_db()
        self.assertEqual(assessment.configuration['scanner'], 'SAFE_WEB_CHECK')
        self.assertEqual(assessment.configuration['coverage']['mode'], '47-rule safe page review')
        self.assertEqual(assessment.configuration['coverage']['reviewed_url'], 'https://www.example.test/contact-us/')
        rule_results = assessment.configuration['coverage']['rule_results']
        self.assertEqual(set(rule_results), set(CHECKLIST_RULE_IDS))
        self.assertEqual(len(rule_results), 47)
        self.assertEqual(rule_results['HDR-02']['status'], 'Passed')
        self.assertEqual(rule_results['INJ-01']['status'], 'Not tested')
        self.assertEqual(rule_results['SSRF-01']['status'], 'Not tested')
        self.assertIn('does not send exploit payloads', rule_results['INJ-01']['evidence'])
        self.assertIn('no credentials were provided', rule_results['AUTH-01']['evidence'])
        self.assertIn('No file or download routes were discovered', rule_results['FILE-01']['evidence'])
        supplemental_checks = assessment.configuration['coverage']['supplemental_checks']
        self.assertEqual(len(supplemental_checks), 10)
        user_agent_check = next(check for check in supplemental_checks if check['name'] == 'User Agent Fuzzer')
        self.assertEqual(user_agent_check['status'], 'Not tested')
        contact_form_review = assessment.configuration['coverage']['contact_form_review']
        self.assertEqual(contact_form_review['contact_forms_detected'], 0)
        rate_limit_check = next(check for check in contact_form_review['checks'] if check['name'] == 'Per-IP rate limiting')
        self.assertEqual(rate_limit_check['status'], 'Not tested')

    def test_assessments_are_listed_newest_first(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='API', code='WEB_ORDER')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='API assessment ordering',
            status=AuditProject.Status.IN_PROGRESS,
        )
        profile = ScanProfile.objects.create(name='Web baseline', code='ZAP-ORDER')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.API,
            base_url='https://example.test',
        )
        older = WebAssessment.objects.create(tenant=self.tenant, audit=audit, target=target, profile=profile)
        newer = WebAssessment.objects.create(tenant=self.tenant, audit=audit, target=target, profile=profile)
        WebAssessment.objects.filter(id=older.id).update(created_at=timezone.now() - timedelta(days=1))
        WebAssessment.objects.filter(id=newer.id).update(created_at=timezone.now())

        response = self.client.get('/api/v1/web-assessments/')

        self.assertEqual(response.status_code, 200)
        rows = response.data['results'] if isinstance(response.data, dict) else response.data
        self.assertEqual([row['id'] for row in rows[:2]], [str(newer.id), str(older.id)])

    def test_stale_running_assessments_are_marked_failed(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='API', code='WEB_STALE')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='Stale assessment audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        profile = ScanProfile.objects.create(name='Web baseline', code='ZAP-STALE')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://example.test',
        )
        stale = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            status=WebAssessment.Status.RUNNING,
            configuration={
                'scanner': 'ZAP',
                'started_at': (timezone.now() - timedelta(hours=1)).isoformat(),
            },
        )
        legacy_stale = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            status=WebAssessment.Status.RUNNING,
            configuration={'scanner': 'ZAP'},
        )
        WebAssessment.objects.filter(id=legacy_stale.id).update(created_at=timezone.now() - timedelta(hours=1))
        current = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            status=WebAssessment.Status.RUNNING,
            configuration={'scanner': 'ZAP', 'started_at': timezone.now().isoformat()},
        )
        queued_without_job = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            status=WebAssessment.Status.QUEUED,
            configuration={'scanner': 'ZAP'},
        )

        response = self.client.get('/api/v1/web-assessments/')

        self.assertEqual(response.status_code, 200)
        stale.refresh_from_db()
        legacy_stale.refresh_from_db()
        current.refresh_from_db()
        queued_without_job.refresh_from_db()
        self.assertEqual(stale.status, WebAssessment.Status.FAILED)
        self.assertIn('time limit', stale.configuration['error'])
        self.assertEqual(legacy_stale.status, WebAssessment.Status.FAILED)
        self.assertEqual(current.status, WebAssessment.Status.RUNNING)
        self.assertEqual(queued_without_job.status, WebAssessment.Status.QUEUED)
        stop_url = f'/api/v1/web-assessments/{current.id}/stop/'
        stopped = self.client.post(stop_url)
        self.assertEqual(stopped.status_code, 200)
        self.assertEqual(stopped.data['status'], WebAssessment.Status.CANCELLED)
        self.assertEqual(self.client.post(stop_url).status_code, 409)

        queued = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            status=WebAssessment.Status.QUEUED,
            configuration={'task_id': 'queued-task'},
        )
        queued_stop = self.client.post(f'/api/v1/web-assessments/{queued.id}/stop/')
        self.assertEqual(queued_stop.status_code, 200)
        self.assertEqual(queued_stop.data['status'], WebAssessment.Status.CANCELLED)

    def test_api_endpoint_check_rejects_external_paths_without_network_request(self):
        audit_type = AuditType.objects.create(tenant=self.tenant, name='API', code='WEB_API_EXTERNAL')
        audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='API endpoint audit',
            status=AuditProject.Status.IN_PROGRESS,
        )
        AuditScope.objects.create(audit=audit, asset=self.asset, included=True)
        profile = ScanProfile.objects.create(name='Web baseline', code='ZAP-QUICK')
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.API,
            base_url='https://example.test',
        )
        endpoint = APIEndpoint.objects.create(
            tenant=self.tenant,
            target=target,
            method='GET',
            path='//outside.example/path',
        )
        assessment = WebAssessment.objects.create(
            tenant=self.tenant,
            audit=audit,
            target=target,
            profile=profile,
            configuration={'scanner': 'API_ENDPOINT_CHECK', 'api_endpoint': str(endpoint.id)},
        )

        with patch('scanners.tasks.execute_web_assessment.apply_async') as enqueue:
            response = self.client.post(
                f'/api/v1/web-assessments/{assessment.id}/execute/',
                {},
                format='json',
            )

        self.assertEqual(response.status_code, 202)
        with patch('scanners.service.urllib.request.build_opener') as build_opener:
            task_result = execute_web_assessment.apply(
                args=[str(assessment.id)],
                task_id=enqueue.call_args.kwargs['task_id'],
            )

        self.assertTrue(task_result.successful())
        assessment.refresh_from_db()
        self.assertEqual(assessment.status, WebAssessment.Status.FAILED)
        self.assertIn('absolute path', assessment.configuration['error'])
        build_opener.assert_not_called()

    def test_openapi_import_registers_declared_routes_without_testing_them(self):
        target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.API,
            base_url='https://api.example.test',
        )
        specification = {
            'openapi': '3.0.0',
            'security': [{'bearerAuth': []}],
            'paths': {
                '/users/{userId}': {
                    'get': {'summary': 'Get user'},
                    'patch': {'security': [], 'operationId': 'updateUser'},
                },
                '//outside.example/path': {
                    'get': {'summary': 'Ignored external path'},
                },
            },
        }

        response = self.client.post(
            '/api/v1/api-endpoints/import-openapi/',
            {
                'tenant': str(self.tenant.id),
                'target': str(target.id),
                'spec': specification,
            },
            format='json',
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(len(response.data['imported']), 2)
        self.assertEqual(APIEndpoint.objects.filter(target=target).count(), 2)
        self.assertTrue(APIEndpoint.objects.get(method='GET').requires_authentication)
        self.assertFalse(APIEndpoint.objects.get(method='PATCH').requires_authentication)

    def create_asset(self, tenant, name):
        return Asset.objects.create(
            tenant=tenant,
            asset_type=self.asset_type,
            criticality=self.criticality,
            environment=self.environment,
            name=name,
        )


class PublicInfoServiceTests(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(code='PUBLIC_INFO', name='Public Info')
        asset_type = AssetType.objects.create(name='Website', code='PUBLIC_INFO')
        criticality = AssetCriticality.objects.create(name='Medium', code='PUBLIC_INFO', score=3)
        environment = Environment.objects.create(name='Test', code='PUBLIC_INFO')
        self.asset = Asset.objects.create(
            tenant=self.tenant,
            asset_type=asset_type,
            criticality=criticality,
            environment=environment,
            name='Example',
            hostname='example.test',
        )
        self.target = WebTarget(
            tenant=self.tenant,
            asset=self.asset,
            base_url='https://example.test/',
            authentication_required=False,
        )

    def test_blocks_domains_resolving_to_non_public_addresses(self):
        private_result = (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            '',
            ('127.0.0.1', 443),
        )
        with patch('web_security.public_info.socket.getaddrinfo', return_value=[private_result]):
            with self.assertRaises(PublicInfoError):
                _resolve_public_addresses('internal.example.test', 443)

    def test_public_info_allows_twenty_seconds_for_a_connection(self):
        class FakeHeaders:
            def get_all(self, _name):
                return []

        class FakeResponse:
            status = 200
            reason = 'OK'
            headers = FakeHeaders()

            def getheader(self, _name):
                return None

        connection = Mock()
        connection.getresponse.return_value = FakeResponse()
        with (
            patch('web_security.public_info._resolve_public_addresses', return_value=['93.184.216.34']),
            patch('web_security.public_info._PinnedHTTPConnection', return_value=connection) as connection_factory,
        ):
            _request_public_once('http://example.test/', 'GET')

        connection_factory.assert_called_once_with('example.test', 80, '93.184.216.34', 20)

    def test_public_info_explains_windows_outbound_socket_permission_error(self):
        error = OSError(13, 'An attempt was made to access a socket in a way forbidden by its access permissions')
        error.winerror = 10013

        message = _network_error_detail(error)

        self.assertIn('Windows denied the backend outbound network socket', message)
        self.assertIn('Windows Firewall', message)
        self.assertIn('approved network proxy', message)

    def test_extracts_license_links_and_public_homepage_metadata_without_fetching_links(self):
        body = b'''<html><head><title>Example</title><meta name="generator" content="CMS"></head>
        <body><form></form><a href="/terms">Terms</a><a href="https://legal.example.test/license">License</a></body></html>'''
        page, links = _homepage_metadata(body, 'https://example.test/', {})
        self.assertEqual(page['title'], 'Example')
        self.assertEqual(page['generator'], 'CMS')
        self.assertEqual(page['form_count'], 1)
        self.assertEqual(len(links), 2)
        self.assertTrue(links[0]['same_origin'])
        self.assertFalse(links[1]['same_origin'])

    def test_extracts_page_language_and_framework_hints(self):
        body = b'''<html lang="en-US"><head><meta name="description" content="Example page">
        <script src="/_next/static/app.js"></script><link rel="stylesheet" href="/assets/bootstrap.css"></head></html>'''
        page, _ = _homepage_metadata(body, 'https://example.test/', {})
        self.assertEqual(page['language'], 'en-US')
        self.assertEqual(page['description'], 'Example page')
        self.assertEqual(page['stylesheet_count'], 1)
        names = {hint['name'] for hint in page['technology_hints']}
        self.assertIn('Next.js', names)
        self.assertIn('Bootstrap', names)
        self.assertIn('JavaScript', {hint['name'] for hint in page['language_hints']})

    def test_reports_registered_and_cached_passive_subdomain_counts(self):
        subdomain_asset = Asset.objects.create(
            tenant=self.tenant,
            asset_type=self.asset.asset_type,
            criticality=self.asset.criticality,
            environment=self.asset.environment,
            name='API',
            hostname='api.example.test',
        )
        verification = DomainOwnershipVerification.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            domain='example.test',
            token='',
            discovered_hostnames=['api.example.test', 'portal.example.test', 'notexample.test'],
            last_discovered_at=timezone.now(),
        )
        self.assertIsNotNone(verification)

        summary = _subdomain_summary(self.target, 'www.example.test')

        self.assertEqual(summary['registered_count'], 1)
        self.assertEqual(summary['registered_hostnames'], [subdomain_asset.hostname])
        self.assertEqual(summary['certificate_transparency']['count'], 2)
        self.assertEqual(summary['certificate_transparency']['hostnames'], ['api.example.test', 'portal.example.test'])

    def test_indicator_percentage_is_limited_to_evaluated_passive_checks(self):
        summary = _security_indicator_summary(
            {'strict-transport-security': 'max-age=123'},
            {'verified': True},
            'https',
            'application/json',
        )
        self.assertEqual(summary['evaluated_count'], 3)
        self.assertEqual(summary['present_count'], 3)
        self.assertEqual(summary['percentage_present'], 100)
        self.assertIn('not a percentage of security', summary['disclaimer'])

    def test_follows_www_to_apex_redirect_and_inspects_the_final_homepage(self):
        target = WebTarget(
            tenant=self.tenant,
            asset=self.asset,
            base_url='https://www.example.test/',
            authentication_required=False,
        )
        redirect_response = {
            'status': 301,
            'reason': 'Moved Permanently',
            'headers': {'location': 'https://example.test/'},
            'content_type': 'text/html',
            'body': b'',
            'body_truncated': False,
            'cookies': [],
            'tls': {'verified': True, 'days_until_expiry': 30},
        }
        final_response = {
            'status': 200,
            'reason': 'OK',
            'headers': {'content-type': 'text/html'},
            'content_type': 'text/html',
            'body': b'<html><head><title>Final homepage</title></head><body><a href="/license">License</a></body></html>',
            'body_truncated': False,
            'cookies': [],
            'tls': {'verified': True, 'days_until_expiry': 30},
        }
        with patch(
            'web_security.public_info._request_public_once',
            side_effect=[redirect_response, final_response],
        ) as request:
            info = collect_public_info(target)

        self.assertEqual(request.call_count, 2)
        self.assertEqual(info['http_status'], 200)
        self.assertEqual(info['final_url'], 'https://example.test/')
        self.assertEqual(info['page']['title'], 'Final homepage')
        self.assertEqual(info['license_links'][0]['url'], 'https://example.test/license')
        self.assertTrue(info['redirect_chain'][0]['followed'])
        self.assertTrue(any('Followed 1 in-domain redirect' in item for item in info['observations']))

    def test_does_not_follow_redirects_outside_the_registered_domain(self):
        response_data = {
            'status': 302,
            'reason': 'Found',
            'headers': {'location': 'https://other.example.test/'},
            'content_type': 'text/html',
            'body': b'',
            'body_truncated': False,
            'cookies': [],
            'tls': {'verified': True, 'days_until_expiry': 30},
        }
        with patch('web_security.public_info._request_public_once', return_value=response_data) as request:
            result = _request_public_url('https://example.test/', 'GET')

        request.assert_called_once()
        self.assertFalse(result['redirect_chain'][0]['followed'])
        self.assertIn('outside the registered domain', result['redirect_note'])

    def test_api_public_info_uses_only_registered_same_origin_options_path(self):
        target = WebTarget(
            tenant=self.tenant,
            asset=self.asset,
            base_url='https://api.example.test',
            authentication_required=False,
        )
        endpoint = APIEndpoint(
            target=target,
            method='POST',
            path='/v1/items?token=do-not-send',
            requires_authentication=True,
        )
        response_data = {
            'status': 204,
            'reason': 'No Content',
            'headers': {},
            'content_type': '',
            'body': b'',
            'body_truncated': False,
            'cookies': [],
            'tls': {'verified': True, 'days_until_expiry': 30},
        }
        with patch('web_security.public_info._request_public_url', return_value=response_data) as request:
            info = collect_public_info(target, endpoint)

        request.assert_called_once_with('https://api.example.test/v1/items', 'OPTIONS')
        self.assertEqual(info['request_method'], 'OPTIONS')
        self.assertIn('query string was omitted', ' '.join(info['observations']))
        self.assertIn('no credentials', ' '.join(info['observations']))
        self.assertIn('parent website homepage was not requested', info['license_note'])


class APIEndpointDiscoveryTests(TestCase):
    class FakeResponse:
        def __init__(self, url, content_type, body):
            self.url = url
            self.headers = {'Content-Type': content_type}
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def read(self, size):
            return self.body[:size]

        def geturl(self):
            return self.url

    class FakeOpener:
        def __init__(self, responses):
            self.responses = responses
            self.requested_urls = []

        def open(self, request, timeout):
            self.requested_urls.append(request.full_url)
            content_type, body = self.responses[request.full_url]
            return APIEndpointDiscoveryTests.FakeResponse(request.full_url, content_type, body)

    def setUp(self):
        self.tenant = Tenant.objects.create(code='API_DISCOVERY', name='API Discovery')
        self.user = get_user_model().objects.create_user(
            email='api-discovery@example.com',
            password='test-password',
        )
        TenantMembership.objects.create(user=self.user, tenant=self.tenant)
        asset_type = AssetType.objects.create(name='Website', code='API_DISCOVERY_WEBSITE')
        criticality = AssetCriticality.objects.create(name='Medium', code='API_DISCOVERY_MEDIUM', score=3)
        environment = Environment.objects.create(name='Test', code='API_DISCOVERY_TEST')
        self.asset = Asset.objects.create(
            tenant=self.tenant,
            asset_type=asset_type,
            criticality=criticality,
            environment=environment,
            name='Authorized API discovery site',
        )
        self.target = WebTarget.objects.create(
            tenant=self.tenant,
            asset=self.asset,
            target_type=WebTarget.TargetType.WEBSITE,
            base_url='https://api.example.test/',
        )
        audit_type = AuditType.objects.create(tenant=self.tenant, name='API discovery', code='API_DISCOVERY')
        self.audit = AuditProject.objects.create(
            tenant=self.tenant,
            audit_type=audit_type,
            name='Authorized API discovery',
            status=AuditProject.Status.IN_PROGRESS,
        )
        self.scope = AuditScope.objects.create(audit=self.audit, asset=self.asset, included=True)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.client.defaults['HTTP_X_TENANT_ID'] = str(self.tenant.id)
        browser_capture = patch(
            'web_security.api_discovery._capture_browser_api_requests',
            return_value={'operations': [], 'warnings': [], 'page_loaded': False},
        )
        browser_capture.start()
        self.addCleanup(browser_capture.stop)

    def test_discovery_imports_public_candidates_without_requesting_candidate_routes(self):
        root_url = 'https://api.example.test/'
        script_url = 'https://api.example.test/static/app.js'
        spec_url = 'https://api.example.test/openapi.json'
        html = (
            '<html><head><link rel="describedby" href="/openapi.json">'
            '<script src="/static/app.js"></script>'
            '<script src="https://outside.example/app.js"></script>'
            '<script src="http://api.example.test/insecure.js"></script></head></html>'
        ).encode()
        script = (
            "fetch('/from-fetch'); axios.get('/from-axios'); "
            "fetch(`/items/${itemId}`); fetch('https://outside.example/ignored');"
        ).encode()
        specification = {
            'openapi': '3.0.0',
            'paths': {
                '/from-spec': {'get': {'summary': 'Documented route'}},
                '/from-fetch': {'post': {'summary': 'Documented override'}},
            },
        }
        responses = {
            root_url: ('text/html', html),
            script_url: ('application/javascript', script),
            spec_url: ('application/json', json.dumps(specification).encode()),
        }
        opener = self.FakeOpener(responses)

        with patch('web_security.api_discovery.build_opener', return_value=opener):
            response = self.client.post(
                '/api/v1/api-endpoints/discover/',
                {
                    'tenant': str(self.tenant.id),
                    'target': str(self.target.id),
                    'authorized': True,
                },
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['discovered'], 5)
        self.assertEqual(
            set(APIEndpoint.objects.filter(target=self.target).values_list('method', 'path')),
            {
                ('GET', '/from-fetch'),
                ('POST', '/from-fetch'),
                ('GET', '/from-axios'),
                ('GET', '/items/{parameter}'),
                ('GET', '/from-spec'),
            },
        )
        self.assertEqual(set(opener.requested_urls), {root_url, script_url, spec_url})
        self.assertFalse(any('/from-fetch' in url or '/from-axios' in url or '/items/' in url for url in opener.requested_urls))
        self.assertTrue(all(endpoint.description.startswith('Discovery candidate;') for endpoint in APIEndpoint.objects.filter(target=self.target)))

    def test_root_openapi_json_is_parsed(self):
        self.target.base_url = 'https://api.example.test/openapi.json'
        self.target.save(update_fields=['base_url'])
        specification = {'openapi': '3.0.0', 'paths': {'/v1/accounts': {'get': {}}}}
        opener = self.FakeOpener({
            self.target.base_url: ('application/json', json.dumps(specification).encode()),
        })

        with patch('web_security.api_discovery.build_opener', return_value=opener):
            response = self.client.post(
                '/api/v1/api-endpoints/discover/',
                {
                    'tenant': str(self.tenant.id),
                    'target': str(self.target.id),
                    'authorized': True,
                },
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['discovered'], 1)
        self.assertTrue(APIEndpoint.objects.filter(target=self.target, method='GET', path='/v1/accounts').exists())
        self.assertEqual(opener.requested_urls, [self.target.base_url])

    def test_api_documentation_links_and_code_examples_are_candidates_not_requested(self):
        root_url = 'https://api.example.test/'
        html = (
            '<html><body><h2>Resources</h2>'
            '<a href="/posts">/posts</a>'
            '<a href="/posts/1/comments">/posts/1/comments</a>'
            '<a href="https://outside.example/private">/private</a>'
            '<a href="/guide">Guide</a>'
            '<pre><code><span>fetch(</span><span>&#39;/posts/1/comments&#39;</span><span>)</span></code></pre>'
            '</body></html>'
        ).encode()
        opener = self.FakeOpener({root_url: ('text/html', html)})

        with patch('web_security.api_discovery.build_opener', return_value=opener):
            response = self.client.post(
                '/api/v1/api-endpoints/discover/',
                {
                    'tenant': str(self.tenant.id),
                    'target': str(self.target.id),
                    'authorized': True,
                },
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            set(APIEndpoint.objects.filter(target=self.target).values_list('method', 'path')),
            {('UNKNOWN', '/posts'), ('GET', '/posts/1/comments')},
        )
        self.assertEqual(opener.requested_urls, [root_url])

    def test_redirects_are_followed_only_within_the_configured_origin(self):
        origin = urlsplit('https://api.example.test')
        request = Request('https://api.example.test/old')
        handler = _SameOriginRedirects(origin)

        same_origin = handler.redirect_request(
            request, None, 302, 'Found', {}, 'https://api.example.test/new'
        )
        self.assertIsNotNone(same_origin)
        self.assertFalse(handler.blocked_cross_origin)

        cross_origin = handler.redirect_request(
            request, None, 302, 'Found', {}, 'https://docs.example.test/new'
        )
        self.assertIsNone(cross_origin)
        self.assertTrue(handler.blocked_cross_origin)
        self.assertEqual(handler.redirect_destination, 'docs.example.test')

    def test_browser_capture_records_same_origin_calls_and_blocks_mutating_or_external_requests(self):
        page_url = 'https://api.example.test/'
        origin = urlsplit(page_url)

        get_allowed, get_candidate, get_cross_origin = _classify_browser_request(
            'https://api.example.test/api/items?limit=5',
            'GET',
            'fetch',
            page_url,
            origin,
        )
        self.assertTrue(get_allowed)
        self.assertFalse(get_cross_origin)
        self.assertEqual((get_candidate['method'], get_candidate['path']), ('GET', '/api/items'))

        post_allowed, post_candidate, post_cross_origin = _classify_browser_request(
            'https://api.example.test/api/items',
            'POST',
            'xhr',
            page_url,
            origin,
        )
        self.assertFalse(post_allowed)
        self.assertFalse(post_cross_origin)
        self.assertEqual((post_candidate['method'], post_candidate['path']), ('POST', '/api/items'))

        external_allowed, external_candidate, external_cross_origin = _classify_browser_request(
            'https://outside.example/api/items',
            'GET',
            'fetch',
            page_url,
            origin,
        )
        self.assertFalse(external_allowed)
        self.assertIsNone(external_candidate)
        self.assertTrue(external_cross_origin)

    def test_browser_capture_can_supply_candidates_when_static_fetch_fails(self):
        browser_candidate = {
            'method': 'GET',
            'path': '/api/runtime',
            'requires_authentication': False,
            'description': 'Discovery candidate; browser observed during the initial page load.',
        }
        with patch(
            'web_security.api_discovery._fetch_document',
            side_effect=APIEndpointDiscoveryError('Static fetch unavailable.'),
        ):
            with patch(
                'web_security.api_discovery._capture_browser_api_requests',
                return_value={
                    'operations': [browser_candidate],
                    'warnings': [],
                    'page_loaded': True,
                },
            ):
                response = self.client.post(
                    '/api/v1/api-endpoints/discover/',
                    {
                        'tenant': str(self.tenant.id),
                        'target': str(self.target.id),
                        'authorized': True,
                    },
                    format='json',
                )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['discovered'], 1)
        self.assertTrue(APIEndpoint.objects.filter(target=self.target, method='GET', path='/api/runtime').exists())

    def test_discovery_requires_authorization_and_an_in_scope_target(self):
        with patch('web_security.views.discover_public_api_routes') as discover:
            unauthorized = self.client.post(
                '/api/v1/api-endpoints/discover/',
                {'tenant': str(self.tenant.id), 'target': str(self.target.id), 'authorized': False},
                format='json',
            )
            self.assertEqual(unauthorized.status_code, 400)
            discover.assert_not_called()

            malformed_target = self.client.post(
                '/api/v1/api-endpoints/discover/',
                {'tenant': str(self.tenant.id), 'target': 'not-a-uuid', 'authorized': True},
                format='json',
            )
            self.assertEqual(malformed_target.status_code, 400)
            discover.assert_not_called()

            self.scope.included = False
            self.scope.save(update_fields=['included'])
            out_of_scope = self.client.post(
                '/api/v1/api-endpoints/discover/',
                {'tenant': str(self.tenant.id), 'target': str(self.target.id), 'authorized': True},
                format='json',
            )

        self.assertEqual(out_of_scope.status_code, 403)
        discover.assert_not_called()
