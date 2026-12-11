import hashlib
import secrets

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from siem.endpoint_monitoring import ENDPOINT_SOURCE, record_endpoint_changes
from siem.models import SecurityEvent
from siem.serializers import SecurityEventSerializer
from .authentication import AgentCredentialAuthentication
from .models import Agent, AgentCapability, AgentCertificate, AgentHeartbeat, AgentJob, AgentUpdate
from .serializers import (
    AgentCapabilitySerializer,
    AgentCertificateSerializer,
    AgentHeartbeatSerializer,
    AgentJobSerializer,
    AgentJobPollSerializer,
    AgentSerializer,
    AgentUpdateSerializer,
)


class TenantScopedViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)

    def get_tenant(self):
        tenant_id = self.request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return None
        membership = self.request.user.memberships.filter(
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

class AgentViewSet(TenantScopedViewSet):
    queryset = Agent.objects.select_related('tenant').prefetch_related('capabilities')
    serializer_class = AgentSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(tenant=tenant) if tenant else self.queryset.none()

    def create(self, request, *args, **kwargs):
        tenant = self.require_tenant()
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token = secrets.token_urlsafe(32)
        agent = serializer.save(
            tenant=tenant,
            status=Agent.Status.ACTIVE,
            credential_hash=hashlib.sha256(token.encode('utf-8')).hexdigest(),
        )
        response_data = self.get_serializer(agent).data
        response_data['agent_token'] = token
        return Response(response_data, status=status.HTTP_201_CREATED, headers={'Cache-Control': 'no-store'})

    def perform_update(self, serializer):
        serializer.save(tenant=self.require_tenant())

    @action(detail=True, methods=['get'], url_path='security-timeline')
    def security_timeline(self, request, pk=None):
        agent = self.get_object()
        events = SecurityEvent.objects.filter(
            tenant_id=agent.tenant_id, source=ENDPOINT_SOURCE,
            normalized_payload__agent_id=str(agent.id),
        ).order_by('-occurred_at', '-id')
        page = self.paginate_queryset(events)
        if page is not None:
            return self.get_paginated_response(SecurityEventSerializer(page, many=True).data)
        return Response(SecurityEventSerializer(events, many=True).data)

    @action(detail=True, methods=['post'])
    def revoke(self, request, pk=None):
        agent = self.get_object()
        agent.status = Agent.Status.REVOKED
        agent.credential_hash = ''
        agent.save(update_fields=('status', 'credential_hash', 'updated_at'))
        return Response(self.get_serializer(agent).data)

    @action(detail=True, methods=['post'], url_path='rotate-token')
    def rotate_token(self, request, pk=None):
        agent = self.get_object()
        token = secrets.token_urlsafe(32)
        agent.credential_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        agent.save(update_fields=('credential_hash', 'updated_at'))
        response_data = self.get_serializer(agent).data
        response_data['agent_token'] = token
        return Response(response_data, headers={'Cache-Control': 'no-store'})


class AgentCapabilityViewSet(TenantScopedViewSet):
    queryset = AgentCapability.objects.select_related('agent').order_by('capability_code')
    serializer_class = AgentCapabilitySerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(agent__tenant=tenant) if tenant else self.queryset.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        if serializer.validated_data['agent'].tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        agent = serializer.validated_data.get('agent', serializer.instance.agent)
        if agent.tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()


class AgentCertificateViewSet(TenantScopedViewSet):
    queryset = AgentCertificate.objects.select_related('agent')
    serializer_class = AgentCertificateSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(agent__tenant=tenant) if tenant else self.queryset.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        if serializer.validated_data['agent'].tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        agent = serializer.validated_data.get('agent', serializer.instance.agent)
        if agent.tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()


class AgentHeartbeatViewSet(viewsets.ModelViewSet):
    queryset = AgentHeartbeat.objects.select_related('agent').order_by('-received_at')
    serializer_class = AgentHeartbeatSerializer
    authentication_classes = (AgentCredentialAuthentication,)
    permission_classes = (permissions.IsAuthenticated,)
    http_method_names = ('get', 'post', 'head', 'options')

    def get_queryset(self):
        agent = self.request.auth
        return self.queryset.filter(agent=agent) if isinstance(agent, Agent) else self.queryset.none()

    @transaction.atomic
    def perform_create(self, serializer):
        agent = self.request.auth
        if not isinstance(agent, Agent):
            raise PermissionDenied('Agent credentials are required.')
        authenticated_hash = agent.credential_hash
        agent = Agent.objects.select_for_update().filter(pk=agent.pk).first()
        if not agent or agent.status != Agent.Status.ACTIVE or agent.credential_hash != authenticated_hash:
            raise PermissionDenied('Agent credentials are inactive.')
        heartbeat = serializer.save(agent=agent)
        agent.last_seen_at = heartbeat.received_at
        baseline = record_endpoint_changes(agent, heartbeat)
        agent.metadata = {**agent.metadata, 'health': heartbeat.details, 'endpoint_monitoring': baseline}
        agent.save(update_fields=('last_seen_at', 'metadata', 'updated_at'))


class AgentJobViewSet(TenantScopedViewSet):
    queryset = AgentJob.objects.select_related('agent').order_by('-created_at')
    serializer_class = AgentJobSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        if not tenant:
            return self.queryset.none()
        return self.queryset.filter(agent__tenant=tenant)

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        if serializer.validated_data['agent'].tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        agent = serializer.validated_data.get('agent', serializer.instance.agent)
        if agent.tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()

    @action(
        detail=False,
        methods=['get'],
        authentication_classes=(AgentCredentialAuthentication,),
        permission_classes=(permissions.IsAuthenticated,),
    )
    def poll(self, request):
        agent = request.auth
        if not isinstance(agent, Agent):
            raise PermissionDenied('Agent credentials are required.')
        jobs = AgentJob.objects.filter(
            agent=agent,
            status__in=(AgentJob.Status.ASSIGNED, AgentJob.Status.RUNNING),
        ).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now())).order_by('created_at')
        return Response(AgentJobPollSerializer(jobs, many=True).data)


class AgentUpdateViewSet(TenantScopedViewSet):
    queryset = AgentUpdate.objects.select_related('agent').order_by('-created_at')
    serializer_class = AgentUpdateSerializer

    def get_queryset(self):
        tenant = self.get_tenant()
        return self.queryset.filter(agent__tenant=tenant) if tenant else self.queryset.none()

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        if serializer.validated_data['agent'].tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        agent = serializer.validated_data.get('agent', serializer.instance.agent)
        if agent.tenant_id != tenant.id:
            raise PermissionDenied('The agent belongs to a different tenant.')
        serializer.save()
