import uuid

from django.conf import settings
from django.db import models

from assets.models import Asset
from findings.models import Finding
from tenants.models import Tenant


class RiskLevel(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='risk_levels', null=True, blank=True)
    name = models.CharField(max_length=50)
    code = models.CharField(max_length=50)
    minimum_score = models.PositiveSmallIntegerField(default=0)
    maximum_score = models.PositiveSmallIntegerField(default=100)


class RiskRegister(models.Model):
    class Status(models.TextChoices):
        OPEN = 'OPEN', 'Open'
        TREATMENT = 'TREATMENT', 'Treatment in progress'
        ACCEPTED = 'ACCEPTED', 'Accepted'
        CLOSED = 'CLOSED', 'Closed'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='risks')
    asset = models.ForeignKey(Asset, on_delete=models.SET_NULL, null=True, blank=True, related_name='risks')
    finding = models.ForeignKey(Finding, on_delete=models.SET_NULL, null=True, blank=True, related_name='risks')
    name = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='owned_risks')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class RiskAssessment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    risk = models.ForeignKey(RiskRegister, on_delete=models.CASCADE, related_name='assessments')
    likelihood = models.PositiveSmallIntegerField(default=1)
    impact = models.PositiveSmallIntegerField(default=1)
    score = models.PositiveSmallIntegerField(default=1)
    risk_level = models.ForeignKey(RiskLevel, on_delete=models.PROTECT, related_name='assessments')
    rationale = models.TextField(blank=True)
    assessed_at = models.DateTimeField(auto_now_add=True)


class RiskTreatment(models.Model):
    class TreatmentType(models.TextChoices):
        MITIGATE = 'MITIGATE', 'Mitigate'
        ACCEPT = 'ACCEPT', 'Accept'
        TRANSFER = 'TRANSFER', 'Transfer'
        AVOID = 'AVOID', 'Avoid'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    risk = models.ForeignKey(RiskRegister, on_delete=models.CASCADE, related_name='treatments')
    treatment_type = models.CharField(max_length=20, choices=TreatmentType.choices)
    plan = models.TextField()
    target_date = models.DateField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class RiskAcceptance(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    risk = models.ForeignKey(RiskRegister, on_delete=models.CASCADE, related_name='acceptances')
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='risk_acceptances')
    justification = models.TextField()
    expires_at = models.DateTimeField(null=True, blank=True)
    approved_at = models.DateTimeField(auto_now_add=True)


class ResidualRisk(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    risk = models.ForeignKey(RiskRegister, on_delete=models.CASCADE, related_name='residual_risks')
    residual_score = models.PositiveSmallIntegerField()
    residual_level = models.ForeignKey(RiskLevel, on_delete=models.PROTECT, related_name='residual_risks')
    rationale = models.TextField(blank=True)
    assessed_at = models.DateTimeField(auto_now_add=True)
