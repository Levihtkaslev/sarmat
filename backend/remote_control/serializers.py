import ipaddress

from rest_framework import serializers

from .models import ManualLocalIP, RemoteApproval, RemoteAuditEvent, RemoteFileTransfer, RemoteSession


class ManualLocalIPSerializer(serializers.ModelSerializer):
    class Meta:
        model = ManualLocalIP
        fields = ('id', 'ip_address', 'name', 'created_at')
        read_only_fields = ('id', 'created_at')

    def validate_ip_address(self, value):
        if ipaddress.ip_address(value) not in ipaddress.ip_network('192.168.0.0/16'):
            raise serializers.ValidationError('Only 192.168.x.x addresses can be added here.')
        return value

    def validate(self, attrs):
        tenant = self.context.get('tenant')
        if tenant and ManualLocalIP.objects.filter(tenant=tenant, ip_address=attrs['ip_address']).exists():
            raise serializers.ValidationError({'ip_address': 'This IP is already in the manual list.'})
        return attrs


class RemoteSessionSerializer(serializers.ModelSerializer):
    class Meta:
        model = RemoteSession
        fields = ('id', 'tenant', 'asset', 'agent', 'requested_by', 'mode', 'status', 'session_token', 'expires_at', 'started_at', 'ended_at', 'created_at')
        read_only_fields = ('id', 'session_token', 'started_at', 'ended_at', 'created_at')


class RemoteApprovalSerializer(serializers.ModelSerializer):
    class Meta:
        model = RemoteApproval
        fields = ('id', 'session', 'approved_by', 'decision', 'reason', 'decided_at')
        read_only_fields = ('id', 'decided_at')


class RemoteAuditEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = RemoteAuditEvent
        fields = ('id', 'tenant', 'session', 'actor', 'event_type', 'details', 'created_at')
        read_only_fields = ('id', 'created_at')


class RemoteFileTransferSerializer(serializers.ModelSerializer):
    class Meta:
        model = RemoteFileTransfer
        fields = ('id', 'tenant', 'agent', 'requested_by', 'direction', 'remote_path', 'file_name', 'file_size', 'status', 'created_at', 'completed_at')
        read_only_fields = ('id', 'created_at', 'completed_at')
