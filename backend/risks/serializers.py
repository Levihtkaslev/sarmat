from rest_framework import serializers

from .models import ResidualRisk, RiskAcceptance, RiskAssessment, RiskLevel, RiskRegister, RiskTreatment


class RiskLevelSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskLevel
        fields = ('id', 'tenant', 'name', 'code', 'minimum_score', 'maximum_score')


class RiskRegisterSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskRegister
        fields = ('id', 'tenant', 'asset', 'finding', 'name', 'description', 'owner', 'status', 'created_at', 'updated_at')
        read_only_fields = ('id', 'created_at', 'updated_at')


class RiskAssessmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskAssessment
        fields = ('id', 'risk', 'likelihood', 'impact', 'score', 'risk_level', 'rationale', 'assessed_at')
        read_only_fields = ('id', 'assessed_at')


class RiskTreatmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskTreatment
        fields = ('id', 'risk', 'treatment_type', 'plan', 'target_date', 'completed_at', 'created_at')
        read_only_fields = ('id', 'created_at')


class RiskAcceptanceSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskAcceptance
        fields = ('id', 'risk', 'approved_by', 'justification', 'expires_at', 'approved_at')
        read_only_fields = ('id', 'approved_at')


class ResidualRiskSerializer(serializers.ModelSerializer):
    class Meta:
        model = ResidualRisk
        fields = ('id', 'risk', 'residual_score', 'residual_level', 'rationale', 'assessed_at')
        read_only_fields = ('id', 'assessed_at')
