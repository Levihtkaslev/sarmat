import uuid

from django.conf import settings
from django.db import models

from assets.models import Asset
from audits.models import ScanExecution
from tenants.models import Tenant


class Vulnerability(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    cve = models.CharField(max_length=30, blank=True)
    cwe = models.CharField(max_length=30, blank=True)
    title = models.CharField(max_length=300)
    description = models.TextField(blank=True)


class Finding(models.Model):
    class Status(models.TextChoices):
        OPEN = 'OPEN', 'Open'
        VALIDATED = 'VALIDATED', 'Validated'
        FALSE_POSITIVE = 'FALSE_POSITIVE', 'False Positive'
        ACCEPTED_RISK = 'ACCEPTED_RISK', 'Accepted Risk'
        REMEDIATED = 'REMEDIATED', 'Remediated'
        CLOSED = 'CLOSED', 'Closed'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='findings')
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='findings')
    execution = models.ForeignKey(ScanExecution, on_delete=models.SET_NULL, null=True, blank=True, related_name='findings')
    vulnerability = models.ForeignKey(Vulnerability, on_delete=models.PROTECT, related_name='findings')
    title = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    severity = models.CharField(max_length=20, default='MEDIUM')
    cvss_score = models.DecimalField(max_digits=4, decimal_places=1, null=True, blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    normalized_data = models.JSONField(default=dict, blank=True)
    first_detected_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)


class FindingEvidence(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='evidence')
    evidence_type = models.CharField(max_length=100)
    storage_reference = models.CharField(max_length=1000)
    content_hash = models.CharField(max_length=128, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    collected_at = models.DateTimeField(auto_now_add=True)


class FindingReview(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='reviews')
    reviewer = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='finding_reviews')
    decision = models.CharField(max_length=30)
    comments = models.TextField(blank=True)
    reviewed_at = models.DateTimeField(auto_now_add=True)
