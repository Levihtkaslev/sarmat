from rest_framework import serializers

from .models import (
    ComplianceControl,
    ComplianceFramework,
    ComplianceGap,
    ComplianceReport,
    ControlAssessment,
    ControlEvidence,
    FrameworkVersion,
)


class ComplianceFrameworkSerializer(serializers.ModelSerializer):
    class Meta:
        model = ComplianceFramework
        fields = ('id', 'tenant', 'code', 'name', 'description', 'is_active')


class FrameworkVersionSerializer(serializers.ModelSerializer):
    class Meta:
        model = FrameworkVersion
        fields = ('id', 'framework', 'version', 'published_at', 'is_current')


class ComplianceControlSerializer(serializers.ModelSerializer):
    class Meta:
        model = ComplianceControl
        fields = ('id', 'framework_version', 'control_code', 'title', 'description')


class ControlAssessmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = ControlAssessment
        fields = ('id', 'tenant', 'audit', 'control', 'status', 'notes', 'assessed_by', 'assessed_at')
        read_only_fields = ('id', 'assessed_at')


class ControlEvidenceSerializer(serializers.ModelSerializer):
    class Meta:
        model = ControlEvidence
        fields = ('id', 'assessment', 'finding_evidence', 'evidence_reference', 'notes')


class ComplianceGapSerializer(serializers.ModelSerializer):
    class Meta:
        model = ComplianceGap
        fields = ('id', 'tenant', 'audit', 'control', 'finding', 'description', 'status')


class ComplianceReportSerializer(serializers.ModelSerializer):
    has_snapshot = serializers.SerializerMethodField()

    def get_has_snapshot(self, report):
        return bool(report.snapshot)

    class Meta:
        model = ComplianceReport
        fields = ('id', 'tenant', 'audit', 'framework', 'file_reference', 'generated_at', 'has_snapshot')
        read_only_fields = ('id', 'generated_at')
