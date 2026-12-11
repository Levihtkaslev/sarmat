from rest_framework import serializers
from accounts.models import TenantMembership

from .models import Incident, IncidentInvestigation, RemediationHistory, RemediationTask, RemediationVerification


class IncidentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Incident
        fields = ('id', 'tenant', 'asset', 'finding', 'title', 'description', 'category', 'severity', 'status', 'assigned_to', 'detected_at', 'resolved_at')
        read_only_fields = ('id', 'detected_at')


class IncidentInvestigationSerializer(serializers.ModelSerializer):
    class Meta:
        model = IncidentInvestigation
        fields = ('id', 'incident', 'investigator', 'summary', 'timeline', 'root_cause', 'created_at')
        read_only_fields = ('id', 'created_at')


class RemediationTaskSerializer(serializers.ModelSerializer):
    assignee_email = serializers.EmailField(source='assigned_to.email', read_only=True, default=None)

    class Meta:
        model = RemediationTask
        fields = ('id', 'tenant', 'finding', 'incident', 'title', 'description', 'assigned_to', 'assignee_email', 'status', 'due_at', 'completed_at', 'created_at')
        read_only_fields = ('id', 'tenant', 'created_at', 'completed_at')

    def validate(self, attrs):
        tenant = self.context['view'].require_tenant()
        for field in ('finding', 'incident'):
            related = attrs.get(field)
            if related is not None and related.tenant_id != tenant.id:
                raise serializers.ValidationError({field: 'Select a record from this organization.'})
        assignee = attrs.get('assigned_to')
        if assignee is not None and not TenantMembership.objects.filter(
            tenant=tenant, user=assignee, is_active=True, user__is_active=True,
        ).exists():
            raise serializers.ValidationError({'assigned_to': 'Select an active member of this organization.'})
        if self.instance and self.instance.status == RemediationTask.Status.COMPLETED:
            raise serializers.ValidationError({'status': 'Completed tasks are read-only.'})
        if attrs.get('status') == RemediationTask.Status.COMPLETED:
            raise serializers.ValidationError({'status': 'Record verification to complete this task.'})
        return attrs


class RecordVerificationSerializer(serializers.Serializer):
    is_verified = serializers.BooleanField()
    evidence_reference = serializers.CharField(max_length=1000)
    notes = serializers.CharField(required=False, allow_blank=True)


class RemediationVerificationSerializer(serializers.ModelSerializer):
    class Meta:
        model = RemediationVerification
        fields = ('id', 'task', 'verifier', 'is_verified', 'evidence_reference', 'notes', 'verified_at')
        read_only_fields = ('id', 'verified_at')


class RemediationHistorySerializer(serializers.ModelSerializer):
    class Meta:
        model = RemediationHistory
        fields = ('id', 'task', 'action', 'old_status', 'new_status', 'details', 'actor', 'created_at')
        read_only_fields = ('id', 'created_at')
