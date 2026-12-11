import uuid

from django.db import models

from assets.models import Asset
from audits.models import AuditProject, ScanProfile
from tenants.models import Tenant


class WebTarget(models.Model):
    class TargetType(models.TextChoices):
        WEBSITE = 'WEBSITE', 'Website'
        API = 'API', 'API'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='web_targets')
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='web_targets')
    target_type = models.CharField(max_length=20, choices=TargetType.choices)
    base_url = models.CharField(max_length=2048)
    authentication_required = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)


class APIEndpoint(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='api_endpoints')
    target = models.ForeignKey(WebTarget, on_delete=models.CASCADE, related_name='endpoints')
    method = models.CharField(max_length=20, default='GET')
    path = models.CharField(max_length=2048)
    requires_authentication = models.BooleanField(default=False)
    description = models.TextField(blank=True)


class DomainOwnershipVerification(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='domain_verifications')
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='domain_verifications')
    domain = models.CharField(max_length=253)
    token = models.CharField(max_length=128)
    discovered_hostnames = models.JSONField(default=list, blank=True)
    discovery_truncated = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    verified_at = models.DateTimeField(null=True, blank=True)
    last_discovered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = ('tenant', 'asset', 'domain')


class WebAssessment(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        RUNNING = 'RUNNING', 'Running'
        COMPLETED = 'COMPLETED', 'Completed'
        FAILED = 'FAILED', 'Failed'
        CANCELLED = 'CANCELLED', 'Cancelled'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='web_assessments')
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='web_assessments')
    target = models.ForeignKey(WebTarget, on_delete=models.CASCADE, related_name='assessments')
    profile = models.ForeignKey(ScanProfile, on_delete=models.PROTECT, related_name='web_assessments')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.QUEUED)
    configuration = models.JSONField(default=dict, blank=True)
    import_digest = models.CharField(max_length=64, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=('tenant', 'audit', 'target', 'import_digest'), name='unique_imported_web_report'),
        ]
