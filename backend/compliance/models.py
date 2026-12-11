import uuid

from django.conf import settings
from django.db import models

from audits.models import AuditProject
from findings.models import Finding, FindingEvidence
from tenants.models import Tenant


class ComplianceFramework(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='compliance_frameworks', null=True, blank=True)
    code = models.CharField(max_length=50)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        unique_together = ('tenant', 'code')


class FrameworkVersion(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    framework = models.ForeignKey(ComplianceFramework, on_delete=models.CASCADE, related_name='versions')
    version = models.CharField(max_length=50)
    published_at = models.DateField(null=True, blank=True)
    is_current = models.BooleanField(default=True)


class ComplianceControl(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    framework_version = models.ForeignKey(FrameworkVersion, on_delete=models.CASCADE, related_name='controls')
    control_code = models.CharField(max_length=50)
    title = models.CharField(max_length=300)
    description = models.TextField(blank=True)

    class Meta:
        unique_together = ('framework_version', 'control_code')


class ControlAssessment(models.Model):
    class Status(models.TextChoices):
        NOT_ASSESSED = 'NOT_ASSESSED', 'Not assessed'
        COMPLIANT = 'COMPLIANT', 'Compliant'
        PARTIAL = 'PARTIAL', 'Partially compliant'
        NON_COMPLIANT = 'NON_COMPLIANT', 'Non-compliant'
        NOT_APPLICABLE = 'NOT_APPLICABLE', 'Not applicable'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='control_assessments')
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='control_assessments')
    control = models.ForeignKey(ComplianceControl, on_delete=models.PROTECT, related_name='assessments')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NOT_ASSESSED)
    notes = models.TextField(blank=True)
    assessed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='compliance_assessments')
    assessed_at = models.DateTimeField(auto_now=True)


class ControlEvidence(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    assessment = models.ForeignKey(ControlAssessment, on_delete=models.CASCADE, related_name='evidence')
    finding_evidence = models.ForeignKey(FindingEvidence, on_delete=models.SET_NULL, null=True, blank=True, related_name='control_mappings')
    evidence_reference = models.CharField(max_length=1000, blank=True)
    notes = models.TextField(blank=True)


class ComplianceGap(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='compliance_gaps')
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='compliance_gaps')
    control = models.ForeignKey(ComplianceControl, on_delete=models.PROTECT, related_name='gaps')
    finding = models.ForeignKey(Finding, on_delete=models.SET_NULL, null=True, blank=True, related_name='compliance_gaps')
    description = models.TextField()
    status = models.CharField(max_length=20, default='OPEN')


class ComplianceReport(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='compliance_reports')
    audit = models.ForeignKey(AuditProject, on_delete=models.CASCADE, related_name='compliance_reports')
    framework = models.ForeignKey(ComplianceFramework, on_delete=models.PROTECT, related_name='reports')
    file_reference = models.CharField(max_length=1000, blank=True)
    snapshot = models.JSONField(default=dict, blank=True)
    generated_at = models.DateTimeField(auto_now_add=True)
