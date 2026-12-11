from rest_framework import serializers

from .models import AuditAssignment, AuditProject, AuditSchedule, AuditScope, AuditType, ScanExecution, ScanJob, ScanProfile


class AuditTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditType
        fields = ('id', 'tenant', 'name', 'code')


class AuditScopeSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditScope
        fields = ('id', 'audit', 'asset', 'included')


class AuditAssignmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditAssignment
        fields = ('id', 'audit', 'user', 'assigned_at')
        read_only_fields = ('id', 'assigned_at')


class AuditScheduleSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditSchedule
        fields = ('id', 'audit', 'scheduled_at', 'timezone_name', 'is_recurring', 'recurrence_rule')


class ScanProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanProfile
        fields = ('id', 'tenant', 'name', 'code', 'configuration')


class ScanJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanJob
        fields = ('id', 'tenant', 'audit', 'profile', 'scan_type', 'status', 'configuration', 'created_at')
        read_only_fields = ('id', 'tenant', 'status', 'created_at')


class ScanExecutionSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanExecution
        fields = ('id', 'scan_job', 'agent', 'started_at', 'completed_at', 'status', 'result_summary')


class AuditProjectSerializer(serializers.ModelSerializer):
    scope_items = AuditScopeSerializer(many=True, read_only=True)

    class Meta:
        model = AuditProject
        fields = ('id', 'tenant', 'audit_type', 'name', 'description', 'status', 'started_at', 'completed_at', 'scope_items', 'created_at', 'updated_at')
        read_only_fields = ('id', 'created_at', 'updated_at')
