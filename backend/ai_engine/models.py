import uuid

from django.conf import settings
from django.db import models

from findings.models import Finding
from tenants.models import Tenant


class AIProvider(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='ai_providers', null=True, blank=True)
    name = models.CharField(max_length=100)
    provider_type = models.CharField(max_length=50, default='LOCAL')
    base_url = models.CharField(max_length=500, blank=True)
    is_active = models.BooleanField(default=True)


class AIModel(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    provider = models.ForeignKey(AIProvider, on_delete=models.CASCADE, related_name='models')
    name = models.CharField(max_length=200)
    model_identifier = models.CharField(max_length=200)
    is_active = models.BooleanField(default=True)


class AIPromptTemplate(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='ai_prompt_templates', null=True, blank=True)
    name = models.CharField(max_length=100)
    purpose = models.CharField(max_length=100)
    version = models.PositiveIntegerField(default=1)
    template = models.TextField()


class AIAnalysisJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        RUNNING = 'RUNNING', 'Running'
        COMPLETED = 'COMPLETED', 'Completed'
        FAILED = 'FAILED', 'Failed'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='ai_analysis_jobs')
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='ai_analysis_jobs')
    model = models.ForeignKey(AIModel, on_delete=models.PROTECT, related_name='analysis_jobs')
    prompt_template = models.ForeignKey(AIPromptTemplate, on_delete=models.PROTECT, related_name='analysis_jobs')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    evidence_snapshot = models.JSONField(default=dict, blank=True)
    output = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)


class AIRecommendation(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    analysis = models.ForeignKey(AIAnalysisJob, on_delete=models.CASCADE, related_name='recommendations')
    recommendation = models.TextField()
    rationale = models.TextField(blank=True)
    evidence_references = models.JSONField(default=list, blank=True)
    requires_approval = models.BooleanField(default=True)
    approved = models.BooleanField(null=True, blank=True)
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name='approved_ai_recommendations')
    approved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class AIConversation(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='ai_conversations')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='ai_conversations')
    title = models.CharField(max_length=300, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class AIConversationMessage(models.Model):
    class Role(models.TextChoices):
        USER = 'USER', 'User'
        ASSISTANT = 'ASSISTANT', 'Assistant'
        SYSTEM = 'SYSTEM', 'System'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    conversation = models.ForeignKey(AIConversation, on_delete=models.CASCADE, related_name='messages')
    role = models.CharField(max_length=20, choices=Role.choices)
    content = models.TextField()
    evidence_references = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class AIUsageLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='ai_usage_logs')
    model = models.ForeignKey(AIModel, on_delete=models.PROTECT, related_name='usage_logs')
    input_tokens = models.PositiveIntegerField(default=0)
    output_tokens = models.PositiveIntegerField(default=0)
    cost = models.DecimalField(max_digits=12, decimal_places=6, default=0)
    created_at = models.DateTimeField(auto_now_add=True)
