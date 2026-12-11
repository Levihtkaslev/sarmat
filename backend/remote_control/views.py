import base64

from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from agents.models import AgentJob

from .models import ManualLocalIP, RemoteApproval, RemoteAuditEvent, RemoteFileTransfer, RemoteFrame, RemoteSession
from .serializers import (
    ManualLocalIPSerializer,
    RemoteApprovalSerializer,
    RemoteAuditEventSerializer,
    RemoteFileTransferSerializer,
    RemoteSessionSerializer,
)
from .network_inventory import NetworkDiscoveryError, get_local_network_entries


class RemoteViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)

    def get_tenant_from_request(self, request):
        tenant_id = request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return None
        membership = request.user.memberships.filter(tenant_id=tenant_id, is_active=True).select_related('tenant').first()
        return membership.tenant if membership else None


class TenantLocalIPAPIView(APIView):
    permission_classes = (permissions.IsAuthenticated,)

    def get_tenant(self, request):
        tenant_id = request.headers.get('X-Tenant-ID')
        membership = request.user.memberships.filter(tenant_id=tenant_id, is_active=True).select_related('tenant').first()
        if not membership:
            raise PermissionDenied('A valid X-Tenant-ID is required.')
        return membership.tenant


class LocalNetworkIPListView(TenantLocalIPAPIView):
    def get(self, request):
        tenant = self.get_tenant(request)
        manual_entries = {
            str(entry.ip_address): entry
            for entry in ManualLocalIP.objects.filter(tenant=tenant)
        }
        discovery_error = ''
        try:
            discovered_entries = get_local_network_entries()
        except NetworkDiscoveryError as error:
            discovered_entries = []
            discovery_error = str(error)

        entries_by_ip = {}
        for address, entry in manual_entries.items():
            entries_by_ip[address] = {
                'id': str(entry.id),
                'manual_id': str(entry.id),
                'ip_address': address,
                'name': entry.name,
                'mac_address': '',
                'interface': '',
                'state': 'MANUALLY ADDED',
                'source': 'Saved entry',
            }

        for entry in discovered_entries:
            address = entry['ip_address']
            manual_entry = manual_entries.get(address)
            entries_by_ip[address] = {
                'id': str(manual_entry.id) if manual_entry else f'observed-{address}',
                'manual_id': str(manual_entry.id) if manual_entry else '',
                'ip_address': address,
                'name': manual_entry.name if manual_entry else entry.get('name', ''),
                'mac_address': entry.get('mac_address', ''),
                'interface': entry.get('interface', ''),
                'state': entry.get('state', ''),
                'source': 'Server interface' if entry.get('state') == 'THIS SERVER' else 'Saved + neighbor table' if manual_entry else 'Neighbor table',
            }

        results = sorted(entries_by_ip.values(), key=lambda entry: tuple(int(part) for part in entry['ip_address'].split('.')))
        return Response({'results': results, 'discovery_error': discovery_error})

    def post(self, request):
        tenant = self.get_tenant(request)
        serializer = ManualLocalIPSerializer(data=request.data, context={'tenant': tenant})
        serializer.is_valid(raise_exception=True)
        entry = serializer.save(tenant=tenant, created_by=request.user)
        return Response(ManualLocalIPSerializer(entry).data, status=status.HTTP_201_CREATED)


class LocalNetworkIPDetailView(TenantLocalIPAPIView):
    def delete(self, request, pk):
        tenant = self.get_tenant(request)
        entry = get_object_or_404(ManualLocalIP, id=pk, tenant=tenant)
        entry.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class RemoteSessionViewSet(RemoteViewSet):
    queryset = RemoteSession.objects.select_related('tenant', 'asset', 'agent', 'requested_by')
    serializer_class = RemoteSessionSerializer

    def get_queryset(self):
        tenant = self.get_tenant_from_request(self.request)
        if not tenant:
            return RemoteSession.objects.none()
        return super().get_queryset().filter(tenant=tenant)

    def perform_create(self, serializer):
        tenant = self.get_tenant_from_request(self.request)
        if not tenant:
            raise PermissionDenied('X-Tenant-ID is required.')
        session = serializer.save(tenant=tenant, requested_by=self.request.user)
        if session.asset.tenant_id != tenant.id or session.agent.tenant_id != tenant.id:
            session.delete()
            raise PermissionDenied('Asset and agent belong to a different tenant.')
        AgentJob.objects.create(
            agent=session.agent,
            job_type='REMOTE_SESSION',
            payload={'session_id': str(session.id), 'session_token': session.session_token, 'mode': session.mode, 'viewer_url': '/remote/' + str(session.id)},

            status='ASSIGNED',
            expires_at=session.expires_at,
        )

    @action(detail=True, methods=['post'])
    def approve(self, request, pk=None):
        session = self.get_object()
        if session.status not in ('REQUESTED', 'APPROVED'):
            return Response({'detail': 'Session cannot be approved.'}, status=status.HTTP_409_CONFLICT)
        RemoteApproval.objects.create(session=session, approved_by=request.user, decision='APPROVED', reason=request.data.get('reason', ''))
        session.status = 'APPROVED'
        session.save(update_fields=('status',))
        RemoteAuditEvent.objects.create(tenant=session.tenant, session=session, actor=request.user, event_type='REMOTE_SESSION_APPROVED')
        return Response(RemoteSessionSerializer(session).data)

    @action(detail=True, methods=['post'], authentication_classes=[], permission_classes=[])
    def upload_frame(self, request, pk=None):
        session = RemoteSession.objects.filter(id=pk).first()
        if not session:
            return Response({'detail': 'Session not found.'}, status=status.HTTP_404_NOT_FOUND)
        if request.headers.get('X-Session-Token') != session.session_token:
            return Response({'detail': 'Invalid session token.'}, status=status.HTTP_403_FORBIDDEN)
        if session.status not in ('APPROVED', 'ACTIVE', 'CONNECTING'):
            return Response({'detail': 'Session is not approved.'}, status=status.HTTP_409_CONFLICT)
        agent_id = request.headers.get('X-Agent-ID')
        if not agent_id or str(session.agent_id) != agent_id:
            return Response({'detail': 'Invalid agent.'}, status=status.HTTP_403_FORBIDDEN)

        try:
            image = base64.b64decode(request.data.get('image', ''), validate=True)
        except Exception:
            return Response({'detail': 'Invalid frame image.'}, status=status.HTTP_400_BAD_REQUEST)

        RemoteFrame.objects.create(
            session=session,
            sequence=int(request.data.get('sequence', 1)),
            width=int(request.data.get('width', 0)),
            height=int(request.data.get('height', 0)),
            image=image,
        )
        return Response({'status': 'accepted'}, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=['get'])
    def latest_frame(self, request, pk=None):
        session = self.get_object()
        supplied_token = request.query_params.get('session_token') or request.headers.get('X-Session-Token')
        if supplied_token != session.session_token:
            return Response({'detail': 'Invalid session token.'}, status=status.HTTP_403_FORBIDDEN)
        frame = session.frames.first()
        if not frame:
            return Response({'detail': 'No frame available.'}, status=status.HTTP_404_NOT_FOUND)
        from django.http import HttpResponse
        return HttpResponse(bytes(frame.image), content_type='image/jpeg')

    @action(detail=True, methods=['post'])
    def end(self, request, pk=None):
        session = self.get_object()
        session.status = 'ENDED'
        session.ended_at = timezone.now()
        session.save(update_fields=('status', 'ended_at'))
        RemoteAuditEvent.objects.create(tenant=session.tenant, session=session, actor=request.user, event_type='REMOTE_SESSION_ENDED')
        return Response(RemoteSessionSerializer(session).data)


class RemoteApprovalViewSet(RemoteViewSet):
    queryset = RemoteApproval.objects.select_related('session', 'approved_by')
    serializer_class = RemoteApprovalSerializer

    def get_queryset(self):
        tenant = self.get_tenant_from_request(self.request)
        if not tenant:
            return RemoteApproval.objects.none()
        return super().get_queryset().filter(session__tenant=tenant)


class RemoteAuditEventViewSet(RemoteViewSet):
    queryset = RemoteAuditEvent.objects.select_related('tenant', 'session', 'actor')
    serializer_class = RemoteAuditEventSerializer

    def get_queryset(self):
        tenant = self.get_tenant_from_request(self.request)
        if not tenant:
            return RemoteAuditEvent.objects.none()
        return super().get_queryset().filter(tenant=tenant)


class RemoteFileTransferViewSet(RemoteViewSet):
    queryset = RemoteFileTransfer.objects.select_related('tenant', 'agent', 'requested_by')
    serializer_class = RemoteFileTransferSerializer

    def perform_create(self, serializer):
        tenant = self.get_tenant_from_request(self.request)
        if not tenant:
            raise PermissionDenied('X-Tenant-ID is required.')
        transfer = serializer.save(tenant=tenant, requested_by=self.request.user)
        if transfer.agent.tenant_id != tenant.id:
            transfer.delete()
            raise PermissionDenied('Agent belongs to a different tenant.')

    def get_queryset(self):
        tenant = self.get_tenant_from_request(self.request)
        if not tenant:
            return RemoteFileTransfer.objects.none()
        return super().get_queryset().filter(tenant=tenant)
