import uuid

from django.conf import settings
from django.db import models

from agents.models import Agent
from assets.models import Asset
from tenants.models import Tenant


class AuditType(models.Model):
    PASSIVE_WEB_REVIEW = 'PASSIVE_WEB_REVIEW'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='audit_types', null=True, blank=True)
    name = models.CharField(max_length=100)
    code = models.CharField(max_length=50)

    class Meta:
        unique_together = ('tenant', 'code')


class AuditProject(models.Model):
    class Status(models.TextChoices):
        DRAFT = 'DRAFT', 'Draft'
        SCHEDULED = 'SCHEDULED', 'Scheduled'
        IN_PROGRESS = 'IN_PROGRESS', 'In Progress'
        REVIEW = 'REVIEW', 'Review'
        COMPLETED = 'COMPLETED', 'Completed'
        CANCELLED = 'CANCELLED', 'Cancelled'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='audit_projects')
    audit_type = models.ForeignKey(AuditType, on_delete=models.PROTECT, related_name='projects')
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.DRAFT)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class AuditScope(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='scope_items')
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='audit_scopes')
    included = models.BooleanField(default=True)


class AuditAssignment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='assignments')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='audit_assignments')
    assigned_at = models.DateTimeField(auto_now_add=True)


class AuditSchedule(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='schedules')
    scheduled_at = models.DateTimeField()
    timezone_name = models.CharField(max_length=100, default='UTC')
    is_recurring = models.BooleanField(default=False)
    recurrence_rule = models.CharField(max_length=500, blank=True)


class ScanProfile(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='scan_profiles', null=True, blank=True)
    name = models.CharField(max_length=100)
    code = models.CharField(max_length=50)
    configuration = models.JSONField(default=dict, blank=True)


class ScanJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        ASSIGNED = 'ASSIGNED', 'Assigned'
        RUNNING = 'RUNNING', 'Running'
        COMPLETED = 'COMPLETED', 'Completed'
        FAILED = 'FAILED', 'Failed'
        CANCELLED = 'CANCELLED', 'Cancelled'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='scan_jobs')
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='scan_jobs')
    profile = models.ForeignKey(ScanProfile, on_delete=models.PROTECT, related_name='scan_jobs')
    scan_type = models.CharField(max_length=100)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    configuration = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class ScanExecution(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan_job = models.ForeignKey(ScanJob, on_delete=models.CASCADE, related_name='executions')
    agent = models.ForeignKey(Agent, on_delete=models.PROTECT, related_name='scan_executions')
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=20, default='QUEUED')
    result_summary = models.JSONField(default=dict, blank=True)
