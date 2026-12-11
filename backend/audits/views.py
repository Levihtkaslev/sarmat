import os

from django.conf import settings
from django.shortcuts import render
from django.db.models import Q
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from accounts.models import TenantMembership
from .models import AuditAssignment, AuditProject, AuditSchedule, AuditScope, AuditType, ScanExecution, ScanJob, ScanProfile
from scanners.models import ScannerEngine
from .serializers import (
    AuditAssignmentSerializer,
    AuditProjectSerializer,
    AuditScheduleSerializer,
    AuditScopeSerializer,
    AuditTypeSerializer,
    ScanExecutionSerializer,
    ScanJobSerializer,
    ScanProfileSerializer,
)


class AllowAnyModelViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.AllowAny,)

class TenantScopedViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)

    def get_tenant(self):
        tenant_id = self.request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return None
        membership = TenantMembership.objects.filter(
            user=self.request.user,
            tenant_id=tenant_id,
            is_active=True,
        ).select_related('tenant').first()
        return membership.tenant if membership else None

    def require_tenant(self):
        tenant = self.get_tenant()
        if not tenant:
            raise PermissionDenied('A valid X-Tenant-ID membership is required.')
        supplied_tenant = self.request.data.get('tenant')
        if supplied_tenant and str(supplied_tenant) != str(tenant.id):
            raise PermissionDenied('The requested tenant does not match your active membership.')
        return tenant


class AuditTypeViewSet(TenantScopedViewSet):
    queryset = AuditType.objects.all()
    serializer_class = AuditTypeSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        if not tenant:
            return self.queryset.none()
        return self.queryset.filter(Q(tenant__isnull=True) | Q(tenant=tenant)).order_by('name', 'code')

    def perform_create(self, serializer):
        serializer.save(tenant=self.require_tenant())

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        if serializer.instance.tenant_id != tenant.id:
            raise PermissionDenied('Default audit types are read-only.')
        serializer.save(tenant=tenant)

    def perform_destroy(self, instance):
        tenant = self.require_tenant()
        if instance.tenant_id != tenant.id:
            raise PermissionDenied('Default audit types are read-only.')
        instance.delete()


class AuditProjectViewSet(TenantScopedViewSet):
    queryset = AuditProject.objects.select_related('tenant', 'audit_type').prefetch_related('scope_items')
    serializer_class = AuditProjectSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(tenant=tenant) if tenant else self.queryset.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        audit_type = serializer.validated_data['audit_type']
        if audit_type.tenant_id and audit_type.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit type belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        audit_type = serializer.validated_data.get('audit_type', serializer.instance.audit_type)
        if audit_type.tenant_id and audit_type.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit type belongs to a different tenant.')
        serializer.save(tenant=tenant)


class AuditScopeViewSet(TenantScopedViewSet):
    queryset = AuditScope.objects.select_related('audit', 'asset')
    serializer_class = AuditScopeSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(audit__tenant=tenant) if tenant else self.queryset.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        audit = serializer.validated_data['audit']
        asset = serializer.validated_data['asset']
        if audit.tenant_id != tenant.id or asset.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit and asset must belong to your tenant.')
        serializer.save()

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        audit = serializer.validated_data.get('audit', serializer.instance.audit)
        asset = serializer.validated_data.get('asset', serializer.instance.asset)
        if audit.tenant_id != tenant.id or asset.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit and asset must belong to your tenant.')
        serializer.save()


class AuditAssignmentViewSet(AllowAnyModelViewSet):
    queryset = AuditAssignment.objects.select_related('audit', 'user')
    serializer_class = AuditAssignmentSerializer


class AuditScheduleViewSet(AllowAnyModelViewSet):
    queryset = AuditSchedule.objects.select_related('audit')
    serializer_class = AuditScheduleSerializer


class ScanProfileViewSet(TenantScopedViewSet):
    queryset = ScanProfile.objects.all()
    serializer_class = ScanProfileSerializer
    http_method_names = ('get', 'head', 'options')

    def get_queryset(self):
        tenant = self.get_tenant()
        if not tenant:
            return self.queryset.none()
        return self.queryset.filter(Q(tenant__isnull=True) | Q(tenant=tenant)).order_by('name')


class ScanJobViewSet(TenantScopedViewSet):
    queryset = ScanJob.objects.select_related('tenant', 'audit', 'profile')
    serializer_class = ScanJobSerializer
    http_method_names = ('get', 'post', 'head', 'options')

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(tenant=tenant) if tenant else self.queryset.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        audit = serializer.validated_data['audit']
        profile = serializer.validated_data['profile']
        scan_type = serializer.validated_data['scan_type'].upper()
        engine = ScannerEngine.objects.filter(
            Q(tenant__isnull=True) | Q(tenant=tenant),
            code=scan_type,
            is_active=True,
        ).first()

        if audit.tenant_id != tenant.id:
            raise PermissionDenied('The selected audit belongs to a different tenant.')
        if audit.status != AuditProject.Status.IN_PROGRESS:
            raise PermissionDenied('Scans can only run in an in-progress audit.')
        if not audit.scope_items.filter(included=True).exists():
            raise PermissionDenied('Add at least one asset to the audit scope before creating a scan.')
        if not engine:
            raise PermissionDenied('The selected scanner engine is not active for this tenant.')
        if profile.code.upper().split('-', 1)[0] != scan_type:
            raise PermissionDenied('The selected scan profile does not match the scanner engine.')
        if profile.tenant_id and profile.tenant_id != tenant.id:
            raise PermissionDenied('The selected scan profile belongs to a different tenant.')

        configuration = {}
        if scan_type == 'NMAP':
            configuration = {'ports': profile.configuration.get('ports', '1-1024')}
        elif scan_type == 'TRIVY':
            supplied_configuration = serializer.validated_data.get('configuration') or {}
            target = str(supplied_configuration.get('target', '.')).strip()
            scan_root = str(getattr(settings, 'TRIVY_SCAN_ROOT', '')).strip()
            if not scan_root:
                raise PermissionDenied('Trivy requires an administrator-configured TRIVY_SCAN_ROOT.')
            if os.path.isabs(target) or not target or '\x00' in target:
                raise PermissionDenied('Trivy targets must be relative paths inside the configured scan root.')
            normalized_target = os.path.normpath(target)
            if normalized_target == '..' or normalized_target.startswith(f'..{os.sep}'):
                raise PermissionDenied('Trivy targets cannot escape the configured scan root.')
            configuration = {'target': target}
        else:
            raise PermissionDenied('Only Nmap and Trivy can run as network scan jobs.')

        serializer.save(
            tenant=tenant,
            scan_type=scan_type,
            status=ScanJob.Status.QUEUED,
            configuration=configuration,
        )

    @action(detail=False, methods=['get'])
    def capabilities(self, request):
        tenant = self.get_tenant()
        if not tenant:
            raise PermissionDenied('A valid X-Tenant-ID membership is required.')
        configured_engines = ScannerEngine.objects.filter(
            Q(tenant__isnull=True) | Q(tenant=tenant),
            is_active=True,
        ).values_list('code', flat=True)
        configured_codes = {code.upper() for code in configured_engines}
        trivy_root = str(settings.TRIVY_SCAN_ROOT).strip()
        available = [
            code for code in ('NMAP', 'TRIVY')
            if code in configured_codes and (code != 'TRIVY' or bool(trivy_root and os.path.isdir(trivy_root)))
        ]
        return Response({
            'available_scan_types': available,
            'trivy_requires_configured_root': 'TRIVY' in configured_codes and not bool(trivy_root),
        })

    @action(detail=True, methods=['post'])
    def execute(self, request, pk=None):
        scan_job = self.get_object()
        scan_type = scan_job.scan_type.upper()
        if scan_type not in ('NMAP', 'TRIVY'):
            return Response(
                {'detail': f"Unsupported scan type: {scan_job.scan_type}"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if scan_job.status not in (ScanJob.Status.QUEUED, ScanJob.Status.FAILED):
            return Response(
                {'detail': f'A scan in {scan_job.status.lower()} status cannot be executed.'},
                status=status.HTTP_409_CONFLICT,
            )
        if scan_job.audit.status != AuditProject.Status.IN_PROGRESS:
            raise PermissionDenied('The audit must remain in progress while the scan runs.')
        if not scan_job.audit.scope_items.filter(included=True).exists():
            raise PermissionDenied('The audit no longer has any included assets.')
        scan_job.status = ScanJob.Status.RUNNING
        scan_job.configuration.pop('error', None)
        scan_job.save(update_fields=['status', 'configuration'])

        if scan_type == 'NMAP':
            from scanners.service import execute_nmap_for_job
            finding_count = execute_nmap_for_job(scan_job)
        else:
            from scanners.service import execute_trivy_for_job
            finding_count = execute_trivy_for_job(scan_job)
        scan_job.refresh_from_db()
        return Response({
            'id': str(scan_job.id),
            'status': scan_job.status,
            'configuration': scan_job.configuration,
            'findings_created': finding_count,
        })


class ScanExecutionViewSet(AllowAnyModelViewSet):
    queryset = ScanExecution.objects.select_related('scan_job', 'agent')
    serializer_class = ScanExecutionSerializer
