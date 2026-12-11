from uuid import UUID

from django.db import transaction
from django.db.models import Q
from django.shortcuts import get_object_or_404
from rest_framework import permissions, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, NotFound
from rest_framework.response import Response

from agents.models import Agent
from audits.models import AuditProject
from .models import ComplianceControl, ComplianceFramework, ComplianceGap, ComplianceReport, ControlAssessment, ControlEvidence, FrameworkVersion
from .workspace import AuditWorkspace, snapshot_csv
from .serializers import (
    ComplianceControlSerializer,
    ComplianceFrameworkSerializer,
    ComplianceGapSerializer,
    ComplianceReportSerializer,
    ControlAssessmentSerializer,
    ControlEvidenceSerializer,
    FrameworkVersionSerializer,
)


class WorkspaceQuery(serializers.Serializer):
    audit = serializers.UUIDField()
    framework = serializers.UUIDField()


class AssessmentInput(WorkspaceQuery):
    control = serializers.UUIDField()
    status = serializers.ChoiceField(choices=ControlAssessment.Status.choices)
    notes = serializers.CharField(required=False, allow_blank=True, max_length=10000)
    finding = serializers.UUIDField(required=False)
    agent = serializers.UUIDField(required=False)
    asset = serializers.UUIDField(required=False)
    check = serializers.ChoiceField(
        choices=['endpoint_protection', 'operating_system', 'firewall', 'bitlocker', 'updates'],
        required=False,
    )

    def validate(self, attrs):
        if attrs['status'] == ControlAssessment.Status.NOT_APPLICABLE and not attrs.get('notes'):
            raise serializers.ValidationError({'notes': 'Explain why this control does not apply.'})
        endpoint_fields = {'agent', 'asset', 'check'}
        if endpoint_fields.intersection(attrs) and not endpoint_fields.issubset(attrs):
            raise serializers.ValidationError({'check': 'Select an agent, scoped asset, and check.'})
        return attrs


class TenantComplianceViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)
    tenant_lookup = 'tenant'
    include_global = False

    def require_tenant(self):
        try:
            tenant_id = UUID(self.request.headers.get('X-Tenant-ID', ''))
        except ValueError:
            raise PermissionDenied('A valid organization is required.') from None
        membership = self.request.user.memberships.filter(tenant_id=tenant_id, is_active=True).select_related('tenant').first()
        if not membership:
            raise PermissionDenied('Active organization membership is required.')
        return membership.tenant

    def get_queryset(self):
        tenant = self.require_tenant()
        criteria = Q(**{self.tenant_lookup: tenant})
        if self.include_global:
            criteria |= Q(**{f'{self.tenant_lookup}__isnull': True})
        return super().get_queryset().filter(criteria).order_by('id')

    def workspace(self, data, serializer_class=WorkspaceQuery):
        inputs = serializer_class(data=data)
        inputs.is_valid(raise_exception=True)
        values = inputs.validated_data
        return AuditWorkspace(self.require_tenant(), values['audit'], values['framework']), values


class ComplianceFrameworkViewSet(TenantComplianceViewSet):
    queryset = ComplianceFramework.objects.all()
    serializer_class = ComplianceFrameworkSerializer
    include_global = True


class FrameworkVersionViewSet(TenantComplianceViewSet):
    queryset = FrameworkVersion.objects.select_related('framework')
    serializer_class = FrameworkVersionSerializer
    tenant_lookup = 'framework__tenant'
    include_global = True


class ComplianceControlViewSet(TenantComplianceViewSet):
    queryset = ComplianceControl.objects.select_related('framework_version')
    serializer_class = ComplianceControlSerializer
    tenant_lookup = 'framework_version__framework__tenant'
    include_global = True


class ControlAssessmentViewSet(TenantComplianceViewSet):
    queryset = ControlAssessment.objects.select_related('tenant', 'audit', 'control', 'assessed_by')
    serializer_class = ControlAssessmentSerializer

    @action(detail=False, methods=['get', 'post'], url_path='audit-review')
    def audit_review(self, request):
        if request.method == 'GET':
            workspace, _ = self.workspace(request.query_params)
            return Response({
                **workspace.snapshot(),
                'assets': list(workspace.assets.values('id', 'name')),
                'findings': list(workspace.findings.values('id', 'title').order_by('title', 'id')),
                'agents': list(Agent.objects.filter(tenant=workspace.tenant, last_seen_at__isnull=False).values('id', 'name')),
            })
        workspace, values = self.workspace(request.data, AssessmentInput)
        control = get_object_or_404(workspace.controls, id=values['control'])
        evidence = []
        if 'finding' in values:
            evidence.append(workspace.finding_evidence(values['finding']))
        if 'agent' in values:
            evidence.append(workspace.endpoint_evidence(values['agent'], values['asset'], values['check']))
        with transaction.atomic():
            AuditProject.objects.select_for_update().get(pk=workspace.audit.pk)
            existing = ControlAssessment.objects.filter(tenant=workspace.tenant, audit=workspace.audit, control=control).order_by('-assessed_at', '-id').first()
            if existing:
                evidence = [
                    {'finding_evidence_id': item.finding_evidence_id, 'evidence_reference': item.evidence_reference, 'notes': item.notes}
                    for item in existing.evidence.all()
                ] + evidence
            assessment = ControlAssessment.objects.create(
                tenant=workspace.tenant, audit=workspace.audit, control=control,
                status=values['status'], notes=values.get('notes', ''), assessed_by=request.user,
            )
            ControlEvidence.objects.bulk_create([ControlEvidence(assessment=assessment, **item) for item in evidence])
        return Response(self.get_serializer(assessment).data, status=status.HTTP_201_CREATED)


class ControlEvidenceViewSet(TenantComplianceViewSet):
    queryset = ControlEvidence.objects.select_related('assessment', 'finding_evidence')
    serializer_class = ControlEvidenceSerializer
    tenant_lookup = 'assessment__tenant'


class ComplianceGapViewSet(TenantComplianceViewSet):
    queryset = ComplianceGap.objects.select_related('tenant', 'audit', 'control', 'finding')
    serializer_class = ComplianceGapSerializer


class ComplianceReportViewSet(TenantComplianceViewSet):
    queryset = ComplianceReport.objects.select_related('tenant', 'audit', 'framework')
    serializer_class = ComplianceReportSerializer

    def get_queryset(self):
        return super().get_queryset().order_by('-generated_at', '-id')

    @action(detail=False, methods=['post'])
    def generate(self, request):
        workspace, _ = self.workspace(request.data)
        report = ComplianceReport.objects.create(
            tenant=workspace.tenant, audit=workspace.audit, framework=workspace.framework,
            snapshot=workspace.snapshot(),
        )
        return Response(self.get_serializer(report).data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=['get'])
    def download(self, request, pk=None):
        report = self.get_object()
        if not report.snapshot:
            raise NotFound('This report has no downloadable snapshot.')
        return snapshot_csv(report)
