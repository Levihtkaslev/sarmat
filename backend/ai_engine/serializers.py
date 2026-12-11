from rest_framework import serializers

from .models import (
    AIAnalysisJob,
    AIConversation,
    AIConversationMessage,
    AIModel,
    AIProvider,
    AIPromptTemplate,
    AIRecommendation,
    AIUsageLog,
)


class AIProviderSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIProvider
        fields = ('id', 'tenant', 'name', 'provider_type', 'base_url', 'is_active')


class AIModelSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIModel
        fields = ('id', 'provider', 'name', 'model_identifier', 'is_active')


class AIPromptTemplateSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIPromptTemplate
        fields = ('id', 'tenant', 'name', 'purpose', 'version', 'template')


class AIRecommendationSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIRecommendation
        fields = ('id', 'analysis', 'recommendation', 'rationale', 'evidence_references', 'requires_approval', 'approved', 'approved_by', 'approved_at', 'created_at')
        read_only_fields = fields


class AIAnalysisJobSerializer(serializers.ModelSerializer):
    recommendations = AIRecommendationSerializer(many=True, read_only=True)

    class Meta:
        model = AIAnalysisJob
        fields = ('id', 'tenant', 'finding', 'model', 'prompt_template', 'status', 'evidence_snapshot', 'output', 'recommendations', 'created_at', 'completed_at')
        read_only_fields = ('id', 'tenant', 'status', 'evidence_snapshot', 'output', 'recommendations', 'created_at', 'completed_at')


class AIConversationMessageSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIConversationMessage
        fields = ('id', 'conversation', 'role', 'content', 'evidence_references', 'created_at')
        read_only_fields = ('id', 'created_at')


class AIConversationSerializer(serializers.ModelSerializer):
    messages = AIConversationMessageSerializer(many=True, read_only=True)

    class Meta:
        model = AIConversation
        fields = ('id', 'tenant', 'user', 'title', 'messages', 'created_at')
        read_only_fields = ('id', 'tenant', 'user', 'created_at')


class AIUsageLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIUsageLog
        fields = ('id', 'tenant', 'model', 'input_tokens', 'output_tokens', 'cost', 'created_at')
        read_only_fields = ('id', 'created_at')
