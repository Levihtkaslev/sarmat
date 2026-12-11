from rest_framework import serializers

from .models import Agent, AgentCapability, AgentCertificate, AgentHeartbeat, AgentJob, AgentUpdate


class AgentCapabilitySerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentCapability
        fields = ('id', 'agent', 'capability_code', 'version')


class AgentCertificateSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentCertificate
        fields = ('id', 'agent', 'fingerprint', 'expires_at', 'revoked_at', 'created_at')
        read_only_fields = ('id', 'created_at')


class AgentHeartbeatSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentHeartbeat
        fields = ('id', 'agent', 'health_status', 'details', 'received_at')
        read_only_fields = ('id', 'agent', 'received_at')


class AgentJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentJob
        fields = ('id', 'agent', 'job_type', 'payload', 'status', 'expires_at', 'started_at', 'completed_at', 'created_at')
        read_only_fields = ('id', 'created_at')
        extra_kwargs = {'payload': {'write_only': True}}


class AgentJobPollSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentJob
        fields = ('id', 'agent', 'job_type', 'payload', 'status', 'expires_at', 'created_at')
        read_only_fields = fields


class AgentUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentUpdate
        fields = ('id', 'agent', 'version', 'package_checksum', 'signature', 'status', 'created_at')
        read_only_fields = ('id', 'created_at')


class AgentSerializer(serializers.ModelSerializer):
    capabilities = AgentCapabilitySerializer(many=True, read_only=True)

    class Meta:
        model = Agent
        fields = ('id', 'tenant', 'name', 'status', 'public_key_fingerprint', 'last_seen_at', 'metadata', 'capabilities', 'created_at', 'updated_at')
        read_only_fields = ('id', 'tenant', 'status', 'last_seen_at', 'created_at', 'updated_at')
