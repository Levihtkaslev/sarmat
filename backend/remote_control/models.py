import secrets
import uuid
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone

from agents.models import Agent
from assets.models import Asset
from tenants.models import Tenant


class ManualLocalIP(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='manual_local_ips')
    ip_address = models.GenericIPAddressField(protocol='IPv4')
    name = models.CharField(max_length=255)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='manual_local_ips')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=('tenant', 'ip_address'), name='uniq_manual_local_ip_tenant'),
        ]
        ordering = ('ip_address',)


class RemoteSession(models.Model):
    class Status(models.TextChoices):
        REQUESTED = 'REQUESTED', 'Requested'
        APPROVED = 'APPROVED', 'Approved'
        CONNECTING = 'CONNECTING', 'Connecting'
        ACTIVE = 'ACTIVE', 'Active'
        ENDED = 'ENDED', 'Ended'
        REJECTED = 'REJECTED', 'Rejected'
        EXPIRED = 'EXPIRED', 'Expired'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='remote_sessions')
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='remote_sessions')
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='remote_sessions')
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='remote_session_requests')
    mode = models.CharField(max_length=20, default='VIEW')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.REQUESTED)
    session_token = models.CharField(max_length=128, unique=True, editable=False)
    expires_at = models.DateTimeField()
    started_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs):
        if not self.session_token:
            self.session_token = secrets.token_urlsafe(48)
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(minutes=15)
        super().save(*args, **kwargs)


class RemoteApproval(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    session = models.ForeignKey(RemoteSession, on_delete=models.CASCADE, related_name='approvals')
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='remote_approvals')
    decision = models.CharField(max_length=20)
    reason = models.TextField(blank=True)
    decided_at = models.DateTimeField(auto_now_add=True)


class RemoteFrame(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    session = models.ForeignKey(RemoteSession, on_delete=models.CASCADE, related_name='frames')
    sequence = models.PositiveIntegerField()
    width = models.PositiveIntegerField(default=0)
    height = models.PositiveIntegerField(default=0)
    image = models.BinaryField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ('-sequence',)


class RemoteAuditEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='remote_audit_events')
    session = models.ForeignKey(RemoteSession, on_delete=models.CASCADE, related_name='audit_events')
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    event_type = models.CharField(max_length=100)
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class RemoteFileTransfer(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        TRANSFERRING = 'TRANSFERRING', 'Transferring'
        COMPLETED = 'COMPLETED', 'Completed'
        FAILED = 'FAILED', 'Failed'
        CANCELLED = 'CANCELLED', 'Cancelled'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='remote_file_transfers')
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='file_transfers')
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='remote_file_transfers')
    direction = models.CharField(max_length=20, default='DOWNLOAD')
    remote_path = models.CharField(max_length=2048)
    file_name = models.CharField(max_length=500)
    file_size = models.PositiveBigIntegerField(default=0)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
