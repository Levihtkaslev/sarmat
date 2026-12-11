import uuid

from django.conf import settings
from django.db import models

from audits.models import AuditProject
from tenants.models import Tenant


class ReportTemplate(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='report_templates', null=True, blank=True)
    name = models.CharField(max_length=200)
    report_type = models.CharField(max_length=100)
    format = models.CharField(max_length=20, default='PDF')
    template_data = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True)


class GeneratedReport(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        GENERATING = 'GENERATING', 'Generating'
        READY = 'READY', 'Ready'
        FAILED = 'FAILED', 'Failed'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='generated_reports')
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='generated_reports', null=True, blank=True)
    template = models.ForeignKey(ReportTemplate, on_delete=models.PROTECT, related_name='generated_reports')
    report_type = models.CharField(max_length=100)
    file_reference = models.CharField(max_length=1000, blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    parameters = models.JSONField(default=dict, blank=True)
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='generated_reports')
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)


class NotificationRule(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='notification_rules')
    event_type = models.CharField(max_length=100)
    channels = models.JSONField(default=list, blank=True)
    is_active = models.BooleanField(default=True)


class Notification(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='notifications')
    event_type = models.CharField(max_length=100)
    message = models.CharField(max_length=1000)
    payload = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=20, default='PENDING')
    created_at = models.DateTimeField(auto_now_add=True)


class NotificationRecipient(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    notification = models.ForeignKey(Notification, on_delete=models.CASCADE, related_name='recipients')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='notifications')
    delivered = models.BooleanField(default=False)
    delivered_at = models.DateTimeField(null=True, blank=True)


class EmailLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    notification = models.ForeignKey(Notification, on_delete=models.CASCADE, related_name='email_logs')
    recipient_email = models.EmailField()
    delivery_status = models.CharField(max_length=30, default='QUEUED')
    provider_message_id = models.CharField(max_length=500, blank=True)
    error_message = models.TextField(blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
