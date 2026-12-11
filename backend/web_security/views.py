import json
import logging
import uuid
from urllib.parse import urlsplit

from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from kombu.exceptions import OperationalError
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.parsers import MultiPartParser
from rest_framework.response import Response

from audits.models import AuditProject, AuditScope, AuditType
from findings.models import Finding
from findings.serializers import FindingSerializer
from scanners.tasks import execute_web_assessment
from .api_discovery import APIEndpointDiscoveryError, discover_public_api_routes
from .models import APIEndpoint, WebAssessment, WebTarget
from .public_info import PublicInfoError, collect_public_info, known_subdomain_source
from .report_import import import_zap_report
from .html_review import save_html_review
from .serializers import APIEndpointSerializer, AssessmentUploadScopeSerializer, WebAssessmentSerializer, WebTargetSerializer, ZAPReportUploadSerializer


logger = logging.getLogger(__name__)


def _reject_web_assessment(assessment, message, response_status):
    configuration = {
        **assessment.configuration,
        'error': message,
        'progress': {
            'phase': 'failed',
            'message': message,
            'updated_at': timezone.now().isoformat(),
        },
    }
    WebAssessment.objects.filter(
        pk=assessment.pk,
        status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.FAILED),
    ).update(status=WebAssessment.Status.FAILED, configuration=configuration)
    return Response({'detail': message}, status=response_status)


def _save_api_endpoint_operations(tenant, target, operations):
    imported = []
    skipped = 0
    with transaction.atomic():
        for operation in operations:
            endpoint = APIEndpoint.objects.filter(
                tenant=tenant,
                target=target,
                method=operation['method'],
                path=operation['path'],
            ).first()
            if endpoint:
                skipped += 1
                continue
            endpoint = APIEndpoint.objects.create(
                tenant=tenant,
                target=target,
                method=operation['method'],
                path=operation['path'],
                requires_authentication=operation['requires_authentication'],
                description=operation['description'][:500],
            )
            imported.append({
                'id': str(endpoint.id),
                'tenant': str(tenant.id),
                'target': str(target.id),
                'method': endpoint.method,
                'path': endpoint.path,
                'requires_authentication': endpoint.requires_authentication,
                'description': endpoint.description,
            })
    return imported, skipped


class TenantViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)

    def get_tenant_from_request(self):
        tenant_id = self.request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return None
        membership = self.request.user.memberships.filter(
            tenant_id=tenant_id,
            is_active=True,
        ).select_related('tenant').first()
        return membership.tenant if membership else None

    def require_tenant(self):
        tenant = self.get_tenant_from_request()
        if not tenant:
            raise PermissionDenied('A valid X-Tenant-ID membership is required.')
        supplied_tenant = self.request.data.get('tenant')
        if supplied_tenant and str(supplied_tenant) != str(tenant.id):
            raise PermissionDenied('The requested tenant does not match your active membership.')
        return tenant


class WebTargetViewSet(TenantViewSet):
    serializer_class = WebTargetSerializer

    def get_queryset(self):
        tenant = self.get_tenant_from_request()
        return WebTarget.objects.filter(tenant=tenant).select_related('tenant', 'asset').order_by('created_at', 'id') if tenant else WebTarget.objects.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        if serializer.validated_data['asset'].tenant_id != tenant.id:
            raise PermissionDenied('The selected asset belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        asset = serializer.validated_data.get('asset', serializer.instance.asset)
        if asset.tenant_id != tenant.id:
            raise PermissionDenied('The selected asset belongs to a different tenant.')
        serializer.save(tenant=tenant)

    @action(detail=True, methods=['get'], url_path='public-info')
    def public_info(self, request, pk=None):
        target = self.get_object()
        if not target.is_active:
            return Response(
                {'detail': 'Resume this target before requesting public information.'},
                status=status.HTTP_409_CONFLICT,
            )

        endpoint = None
        endpoint_id = request.query_params.get('endpoint_id')
        subdomain_hostname = request.query_params.get('subdomain_hostname')
        if endpoint_id and subdomain_hostname:
            return Response(
                {'detail': 'Request either an API endpoint or a subdomain, not both.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if endpoint_id:
            endpoint = get_object_or_404(
                APIEndpoint,
                pk=endpoint_id,
                tenant=target.tenant,
                target=target,
            )

        info_target = target
        subdomain_source = None
        if subdomain_hostname:
            known_subdomain = known_subdomain_source(target, subdomain_hostname)
            if not known_subdomain:
                return Response(
                    {'detail': 'This hostname is not a registered or cached passive subdomain of the selected target.'},
                    status=status.HTTP_404_NOT_FOUND,
                )
            normalized_hostname, subdomain_source = known_subdomain
            info_target = WebTarget(
                tenant=target.tenant,
                asset=target.asset,
                target_type=WebTarget.TargetType.WEBSITE,
                base_url=f'https://{normalized_hostname}/',
                authentication_required=False,
                is_active=True,
            )

        try:
            information = collect_public_info(info_target, endpoint)
            if subdomain_source:
                information['subdomain_lookup'] = {
                    'hostname': normalized_hostname,
                    'source': subdomain_source,
                    'label': (
                        'Registered in this tenant inventory; reachability has not been assessed.'
                        if subdomain_source == 'tenant_inventory'
                        else 'Listed in passive Certificate Transparency data; current DNS/reachability is not implied.'
                    ),
                    'scope_note': 'This click performed one unauthenticated homepage GET and passive response inspection only. No exploitability tests were run.',
                }
            return Response(information)
        except PublicInfoError as error:
            logger.warning('Public target information request failed for target %s: %s', target.id, error)
            return Response({'detail': str(error)}, status=status.HTTP_502_BAD_GATEWAY)


class APIEndpointViewSet(TenantViewSet):
    serializer_class = APIEndpointSerializer

    def get_queryset(self):
        tenant = self.get_tenant_from_request()
        return APIEndpoint.objects.filter(tenant=tenant).select_related('tenant', 'target') if tenant else APIEndpoint.objects.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        if serializer.validated_data['target'].tenant_id != tenant.id:
            raise PermissionDenied('The selected target belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        target = serializer.validated_data.get('target', serializer.instance.target)
        if target.tenant_id != tenant.id:
            raise PermissionDenied('The selected target belongs to a different tenant.')
        serializer.save(tenant=tenant)

    @action(detail=False, methods=['post'], url_path='import-openapi')
    def import_openapi(self, request):
        tenant = self.require_tenant()
        target = get_object_or_404(
            WebTarget,
            pk=request.data.get('target'),
            tenant=tenant,
        )
        specification = request.data.get('spec')
        if not isinstance(specification, dict) or not (
            specification.get('openapi') or specification.get('swagger')
        ):
            return Response(
                {'detail': 'Upload a valid OpenAPI or Swagger JSON specification.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        paths = specification.get('paths')
        if not isinstance(paths, dict) or not paths:
            return Response(
                {'detail': 'The specification must contain a non-empty paths object.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            specification_size = len(json.dumps(specification).encode('utf-8'))
        except (TypeError, ValueError):
            return Response(
                {'detail': 'The API specification must be valid JSON data.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if specification_size > 2 * 1024 * 1024:
            return Response(
                {'detail': 'The API specification exceeds the 2 MB import limit.'},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )

        supported_methods = {'get', 'post', 'put', 'patch', 'delete', 'options', 'head'}
        global_security = specification.get('security', [])
        operations = []
        for path, path_item in paths.items():
            if not isinstance(path, str) or not path.startswith('/') or path.startswith('//'):
                continue
            if len(path) > 2048:
                continue
            if not isinstance(path_item, dict):
                continue
            for method, operation in path_item.items():
                normalized_method = method.lower()
                if normalized_method not in supported_methods or not isinstance(operation, dict):
                    continue
                operations.append((normalized_method.upper(), path, operation))
                if len(operations) > 500:
                    return Response(
                        {'detail': 'The specification contains more than 500 API operations.'},
                        status=status.HTTP_400_BAD_REQUEST,
                    )

        endpoint_operations = [
            {
                'method': method,
                'path': path,
                'description': str(operation.get('summary') or operation.get('operationId') or ''),
                'requires_authentication': bool(operation.get('security', global_security)),
            }
            for method, path, operation in operations
        ]
        imported, skipped = _save_api_endpoint_operations(tenant, target, endpoint_operations)
        return Response({'imported': imported, 'skipped_existing': skipped}, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=['post'], url_path='discover')
    def discover(self, request):
        tenant = self.require_tenant()
        if request.data.get('authorized') is not True:
            return Response(
                {'detail': 'Confirm that you are authorized to discover public API references for this target.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            target_id = uuid.UUID(str(request.data.get('target')))
        except (AttributeError, TypeError, ValueError):
            return Response(
                {'detail': 'Choose a valid active target.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        target = get_object_or_404(
            WebTarget,
            pk=target_id,
            tenant=tenant,
        )
        try:
            parsed_target = urlsplit(target.base_url.strip())
            _ = parsed_target.port
        except ValueError:
            return Response(
                {'detail': 'Choose an active target with a valid HTTP(S) URL.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if (
            not target.is_active
            or parsed_target.scheme not in ('http', 'https')
            or not parsed_target.hostname
            or parsed_target.username
            or parsed_target.password
            or parsed_target.fragment
        ):
            return Response(
                {'detail': 'Choose an active target with a valid HTTP(S) URL.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        is_in_scope = AuditScope.objects.filter(
            audit__tenant=tenant,
            audit__status='IN_PROGRESS',
            asset=target.asset,
            included=True,
        ).exists()
        if not is_in_scope:
            raise PermissionDenied('Include this target asset in an in-progress audit before discovering API routes.')

        try:
            discovery = discover_public_api_routes(target.base_url)
        except APIEndpointDiscoveryError as error:
            return Response(
                {'detail': str(error)},
                status=status.HTTP_502_BAD_GATEWAY,
            )

        operations = discovery['operations']
        imported, skipped = _save_api_endpoint_operations(tenant, target, operations)
        return Response({
            'sources_checked': len(discovery['sources_checked']),
            'discovered': len(operations),
            'imported': imported,
            'skipped_existing': skipped,
            'warnings': discovery['warnings'],
            'message': (
                'Discovery reads only the target page, same-origin linked scripts, and linked API specifications. '
                'It does not guess paths or request discovered API routes.'
            ),
        })


class WebAssessmentViewSet(TenantViewSet):
    serializer_class = WebAssessmentSerializer

    @action(detail=False, methods=['post'], url_path='import-report', parser_classes=[MultiPartParser])
    def import_report(self, request):
        upload = ZAPReportUploadSerializer(data=request.data)
        upload.is_valid(raise_exception=True)
        data = upload.validated_data
        target, audit = self._upload_scope(data)
        assessment, created = import_zap_report(data['report'], target, audit)
        return self._upload_result(assessment, created)

    @action(detail=False, methods=['post'], url_path='review-html', parser_classes=[MultiPartParser])
    def review_html(self, request):
        upload = AssessmentUploadScopeSerializer(data=request.data)
        upload.is_valid(raise_exception=True)
        target, audit = self._upload_scope(upload.validated_data)
        assessment, created = save_html_review(request.FILES.getlist('pages'), target, audit)
        return self._upload_result(assessment, created)

    def _upload_scope(self, data):
        tenant = self.require_tenant()
        target = get_object_or_404(WebTarget.objects.select_related('asset'), pk=data['target'], tenant=tenant, asset__tenant=tenant)
        audit = get_object_or_404(AuditProject, pk=data['audit'], tenant=tenant)
        if not AuditScope.objects.filter(audit=audit, asset=target.asset, included=True).exists():
            raise PermissionDenied('The website asset must be included in the selected audit scope.')
        return target, audit

    def _upload_result(self, assessment, created):
        return Response(
            {'assessment': self.get_serializer(assessment).data, 'created': created},
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    def get_queryset(self):
        tenant = self.get_tenant_from_request()
        if not tenant:
            return WebAssessment.objects.none()
        timeout_seconds = getattr(settings, 'WEB_ASSESSMENT_TIMEOUT', 300)
        running_assessments = WebAssessment.objects.filter(
            tenant=tenant,
            status=WebAssessment.Status.RUNNING,
        )
        now = timezone.now()
        for assessment in running_assessments:
            started_at_value = assessment.configuration.get('started_at')
            started_at = parse_datetime(started_at_value) if isinstance(started_at_value, str) else None
            if started_at and timezone.is_naive(started_at):
                started_at = timezone.make_aware(started_at, timezone.get_current_timezone())
            if not started_at:
                started_at = assessment.created_at
            if (now - started_at).total_seconds() > timeout_seconds + 30:
                assessment.status = WebAssessment.Status.FAILED
                assessment.configuration = {
                    **assessment.configuration,
                    'error': f'The assessment remained in progress beyond the {timeout_seconds}-second time limit and was marked failed.',
                }
                running_assessments.filter(pk=assessment.pk).update(status=assessment.status, configuration=assessment.configuration)

        queued_assessments = WebAssessment.objects.filter(
            tenant=tenant,
            status=WebAssessment.Status.QUEUED,
        )
        queue_timeout = getattr(settings, 'WEB_ASSESSMENT_QUEUE_TIMEOUT', 900)
        for assessment in queued_assessments:
            queued_at_value = assessment.configuration.get('queued_at')
            queued_at = parse_datetime(queued_at_value) if isinstance(queued_at_value, str) else None
            if queued_at and timezone.is_naive(queued_at):
                queued_at = timezone.make_aware(queued_at, timezone.get_current_timezone())
            if not queued_at:
                queued_at = assessment.created_at
            has_task = bool(assessment.configuration.get('task_id'))
            timeout = queue_timeout if has_task else 60
            if (now - queued_at).total_seconds() > timeout:
                message = (
                    f'The background worker did not claim this assessment within {timeout} seconds.'
                    if has_task
                    else 'This assessment was left queued without a background worker job.'
                )
                configuration = {
                    **assessment.configuration,
                    'error': message,
                    'progress': {
                        'phase': 'failed',
                        'message': message,
                        'updated_at': now.isoformat(),
                    },
                }
                queued_assessments.filter(pk=assessment.pk).update(
                    status=WebAssessment.Status.FAILED,
                    configuration=configuration,
                )
        return WebAssessment.objects.filter(tenant=tenant).select_related(
            'tenant', 'audit', 'target', 'profile',
        ).order_by('-created_at', '-id')

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        audit = serializer.validated_data['audit']
        target = serializer.validated_data['target']
        profile = serializer.validated_data['profile']
        if audit.tenant_id != tenant.id or target.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit and target must belong to your tenant.')
        if profile.tenant_id and profile.tenant_id != tenant.id:
            raise PermissionDenied('The selected scan profile belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        audit = serializer.validated_data.get('audit', serializer.instance.audit)
        target = serializer.validated_data.get('target', serializer.instance.target)
        profile = serializer.validated_data.get('profile', serializer.instance.profile)
        if audit.tenant_id != tenant.id or target.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit and target must belong to your tenant.')
        if profile.tenant_id and profile.tenant_id != tenant.id:
            raise PermissionDenied('The selected scan profile belongs to a different tenant.')
        serializer.save(tenant=tenant)

    @action(detail=True, methods=['get'])
    def findings(self, request, pk=None):
        assessment = self.get_object()
        findings = Finding.objects.filter(
            tenant=assessment.tenant,
            asset=assessment.target.asset,
            normalized_data__assessment_id=str(assessment.id),
        ).select_related('tenant', 'asset', 'execution', 'vulnerability').prefetch_related('evidence').order_by('-first_detected_at')
        return Response(FindingSerializer(findings, many=True).data)

    @action(detail=True, methods=['post'])
    def stop(self, request, pk=None):
        assessment = self.get_object()
        configuration = dict(assessment.configuration or {})
        configuration['progress'] = {
            'phase': 'cancelled',
            'message': 'Assessment was cancelled by the user.',
            'updated_at': timezone.now().isoformat(),
        }
        stopped = WebAssessment.objects.filter(
            pk=assessment.pk,
            tenant=assessment.tenant,
            status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.RUNNING),
        ).update(status=WebAssessment.Status.CANCELLED, configuration=configuration)
        if not stopped:
            return Response({'detail': 'The assessment is no longer queued or running.'}, status=status.HTTP_409_CONFLICT)
        assessment.refresh_from_db()
        return Response(self.get_serializer(assessment).data)

    @action(detail=True, methods=['post'])
    def execute(self, request, pk=None):
        is_homepage_check = False
        current = self.get_object()
        with transaction.atomic():
            assessment = WebAssessment.objects.select_for_update().select_related(
                'tenant', 'audit', 'target', 'target__asset',
            ).get(pk=current.pk, tenant=current.tenant)
            if assessment.import_digest is not None:
                return Response({'detail': 'Imported reports cannot be executed.'}, status=status.HTTP_409_CONFLICT)
            if assessment.status not in (WebAssessment.Status.QUEUED, WebAssessment.Status.FAILED):
                return Response(
                    {'detail': f'An assessment in {assessment.status.lower()} status cannot be executed.'},
                    status=status.HTTP_409_CONFLICT,
                )
            if assessment.status == WebAssessment.Status.QUEUED and assessment.configuration.get('task_id'):
                return Response(
                    {'detail': 'This assessment already has a background job.'},
                    status=status.HTTP_409_CONFLICT,
                )
            if assessment.audit.status != 'IN_PROGRESS':
                return _reject_web_assessment(
                    assessment,
                    'The audit must remain in progress while the assessment runs.',
                    status.HTTP_403_FORBIDDEN,
                )
            if not assessment.target.is_active:
                return _reject_web_assessment(
                    assessment,
                    'The target is paused and cannot be assessed.',
                    status.HTTP_403_FORBIDDEN,
                )
            is_in_scope = AuditScope.objects.filter(
                audit=assessment.audit,
                asset=assessment.target.asset,
                included=True,
            ).exists()
            if not is_in_scope:
                return _reject_web_assessment(
                    assessment,
                    'Add the target asset to this audit scope before running the assessment.',
                    status.HTTP_403_FORBIDDEN,
                )

            scanner = assessment.configuration.get('scanner')
            if assessment.audit.audit_type.code == AuditType.PASSIVE_WEB_REVIEW and scanner not in ('API_ENDPOINT_CHECK', 'SAFE_WEB_CHECK'):
                return _reject_web_assessment(assessment, 'This audit is scoped to passive HTTP checks.', status.HTTP_403_FORBIDDEN)

            if scanner == 'SAFE_WEB_CHECK':
                homepage_method = 'GET'
                is_homepage_check = True
            elif scanner == 'API_ENDPOINT_CHECK':
                homepage_method = assessment.configuration.get('homepage_method')
                is_homepage_check = homepage_method in ('GET', 'HEAD') and not assessment.configuration.get('api_endpoint')
                endpoint = APIEndpoint.objects.filter(
                    id=assessment.configuration.get('api_endpoint'),
                    tenant=assessment.tenant,
                    target=assessment.target,
                ).first()
                if not is_homepage_check and not endpoint:
                    return _reject_web_assessment(
                        assessment,
                        'The API endpoint must belong to this tenant and target.',
                        status.HTTP_403_FORBIDDEN,
                    )

            active_assessment = WebAssessment.objects.filter(
                tenant=assessment.tenant,
                target=assessment.target,
                status__in=(WebAssessment.Status.QUEUED, WebAssessment.Status.RUNNING),
            ).exclude(pk=assessment.pk).first()
            if active_assessment:
                return _reject_web_assessment(
                    assessment,
                    'Another assessment for this target is already queued or running.',
                    status.HTTP_409_CONFLICT,
                )

            task_id = str(uuid.uuid4())
            queued_at = timezone.now()
            configuration = {
                **assessment.configuration,
                'task_id': task_id,
                'queued_at': queued_at.isoformat(),
                'progress': {
                    'phase': 'queued',
                    'message': 'Assessment is queued and waiting for a background worker.',
                    'updated_at': queued_at.isoformat(),
                },
            }
            configuration.pop('error', None)
            assessment.status = WebAssessment.Status.QUEUED
            assessment.configuration = configuration
            assessment.save(update_fields=['status', 'configuration'])

        if is_homepage_check:
            from scanners.service import execute_api_endpoint_check

            homepage = APIEndpoint(
                tenant=assessment.tenant,
                target=assessment.target,
                method=homepage_method,
                path='/',
            )
            execute_api_endpoint_check(assessment, homepage)
            assessment.refresh_from_db()
            return Response(self.get_serializer(assessment).data)

        try:
            execute_web_assessment.apply_async(args=[str(assessment.pk)], task_id=task_id)
        except (OperationalError, OSError):
            logger.exception('Could not queue web assessment %s.', assessment.pk)
            message = 'Could not queue the assessment because the background broker is unavailable. Confirm Redis is running and try again.'
            configuration.update({
                'error': message,
                'progress': {
                    'phase': 'failed',
                    'message': message,
                    'updated_at': timezone.now().isoformat(),
                },
            })
            WebAssessment.objects.filter(
                pk=assessment.pk,
                status=WebAssessment.Status.QUEUED,
                configuration__task_id=task_id,
            ).update(status=WebAssessment.Status.FAILED, configuration=configuration)
            return Response({'detail': message}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

        assessment.refresh_from_db()
        return Response(self.get_serializer(assessment).data, status=status.HTTP_202_ACCEPTED)
