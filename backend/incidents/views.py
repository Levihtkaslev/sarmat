from uuid import UUID

from django.db import transaction
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from accounts.models import TenantMembership
from .models import Incident, IncidentInvestigation, RemediationHistory, RemediationTask, RemediationVerification
from .serializers import (
    IncidentInvestigationSerializer,
    IncidentSerializer,
    RecordVerificationSerializer,
    RemediationHistorySerializer,
    RemediationTaskSerializer,
    RemediationVerificationSerializer,
)


class ReadWriteViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.AllowAny,)


class IncidentViewSet(ReadWriteViewSet):
    queryset = Incident.objects.select_related('tenant', 'asset', 'finding', 'assigned_to')
    serializer_class = IncidentSerializer


class IncidentInvestigationViewSet(ReadWriteViewSet):
    queryset = IncidentInvestigation.objects.select_related('incident', 'investigator')
    serializer_class = IncidentInvestigationSerializer


class RemediationTenantMixin:
    permission_classes = (permissions.IsAuthenticated,)

    def require_tenant(self):
        try:
            tenant_id = UUID(self.request.headers.get('X-Tenant-ID', ''))
        except ValueError:
            raise PermissionDenied('A valid organization is required.')
        membership = self.request.user.memberships.filter(
            tenant_id=tenant_id, is_active=True,
        ).select_related('tenant').first()
        if not membership:
            raise PermissionDenied('Active organization membership is required.')
        return membership.tenant


class RemediationTaskViewSet(RemediationTenantMixin, viewsets.ModelViewSet):
    serializer_class = RemediationTaskSerializer

    def get_queryset(self):
        tasks = RemediationTask.objects.filter(tenant=self.require_tenant())
        finding_id = self.request.query_params.get('finding') if self.action == 'list' else None
        if finding_id:
            try:
                tasks = tasks.filter(finding_id=UUID(finding_id))
            except ValueError:
                return tasks.none()
        if self.action in ('update', 'partial_update', 'verify'):
            return tasks.select_for_update()
        return tasks.select_related('assigned_to').order_by('-created_at', '-id')

    @action(detail=False, methods=['get'])
    def assignees(self, request):
        members = TenantMembership.objects.filter(
            tenant=self.require_tenant(), is_active=True, user__is_active=True,
        ).order_by('user__email').values('user_id', 'user__email')
        return Response([{'id': member['user_id'], 'email': member['user__email']} for member in members])

    @transaction.atomic
    def perform_create(self, serializer):
        task = serializer.save(tenant=self.require_tenant())
        RemediationHistory.objects.create(task=task, actor=self.request.user, action='CREATED', new_status=task.status)

    @transaction.atomic
    def update(self, request, *args, **kwargs):
        return super().update(request, *args, **kwargs)

    def perform_update(self, serializer):
        previous_status = serializer.instance.status
        task = serializer.save()
        RemediationHistory.objects.create(
            task=task, actor=self.request.user, action='UPDATED',
            old_status=previous_status, new_status=task.status,
            details={'fields': list(serializer.validated_data)},
        )

    @action(detail=True, methods=['post'])
    @transaction.atomic
    def verify(self, request, pk=None):
        task = self.get_object()
        if task.status != RemediationTask.Status.VERIFYING:
            return Response({'detail': 'Move the task to Verifying before recording a result.'}, status=status.HTTP_409_CONFLICT)
        result = RecordVerificationSerializer(data=request.data)
        result.is_valid(raise_exception=True)
        verification = RemediationVerification.objects.create(task=task, verifier=request.user, **result.validated_data)
        task.status = RemediationTask.Status.COMPLETED if verification.is_verified else RemediationTask.Status.IN_PROGRESS
        task.completed_at = timezone.now() if verification.is_verified else None
        task.save(update_fields=['status', 'completed_at'])
        RemediationHistory.objects.create(
            task=task, actor=request.user, action='VERIFIED' if verification.is_verified else 'VERIFICATION_FAILED',
            old_status=RemediationTask.Status.VERIFYING, new_status=task.status,
            details={'verification_id': str(verification.id)},
        )
        return Response(self.get_serializer(task).data)


class RemediationVerificationViewSet(RemediationTenantMixin, viewsets.ReadOnlyModelViewSet):
    serializer_class = RemediationVerificationSerializer

    def get_queryset(self):
        queryset = RemediationVerification.objects.filter(task__tenant=self.require_tenant()).order_by('-verified_at')
        task = self.request.query_params.get('task')
        if task:
            try:
                queryset = queryset.filter(task_id=UUID(task))
            except ValueError:
                return queryset.none()
        return queryset


class RemediationHistoryViewSet(RemediationTenantMixin, viewsets.ReadOnlyModelViewSet):
    serializer_class = RemediationHistorySerializer

    def get_queryset(self):
        return RemediationHistory.objects.filter(task__tenant=self.require_tenant()).order_by('-created_at')
