import uuid

from django.db import models

from assets.models import Asset
from incidents.models import Incident
from tenants.models import Tenant


class SecurityEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='security_events')
    asset = models.ForeignKey(Asset, on_delete=models.SET_NULL, null=True, blank=True, related_name='security_events')
    source = models.CharField(max_length=100)
    event_type = models.CharField(max_length=100)
    severity = models.CharField(max_length=20, default='INFORMATIONAL')
    raw_payload = models.JSONField(default=dict, blank=True)
    normalized_payload = models.JSONField(default=dict, blank=True)
    occurred_at = models.DateTimeField()
    ingested_at = models.DateTimeField(auto_now_add=True)


class DetectionRule(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='detection_rules', null=True, blank=True)
    name = models.CharField(max_length=200)
    rule_type = models.CharField(max_length=50, default='CUSTOM')
    query = models.TextField(blank=True)
    severity = models.CharField(max_length=20, default='MEDIUM')
    is_active = models.BooleanField(default=True)


class SecurityAlert(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='security_alerts')
    rule = models.ForeignKey(DetectionRule, on_delete=models.SET_NULL, null=True, blank=True, related_name='alerts')
    event = models.ForeignKey(SecurityEvent, on_delete=models.CASCADE, related_name='alerts')
    incident = models.ForeignKey(Incident, on_delete=models.SET_NULL, null=True, blank=True, related_name='security_alerts')
    title = models.CharField(max_length=300)
    status = models.CharField(max_length=20, default='NEW')
    severity = models.CharField(max_length=20, default='MEDIUM')
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class ThreatFeed(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='threat_feeds', null=True, blank=True)
    name = models.CharField(max_length=200)
    feed_type = models.CharField(max_length=50)
    source_url = models.CharField(max_length=1000, blank=True)
    is_active = models.BooleanField(default=True)


class IndicatorOfCompromise(models.Model):
    class IOCType(models.TextChoices):
        IP = 'IP', 'IP address'
        DOMAIN = 'DOMAIN', 'Domain'
        HASH = 'HASH', 'File hash'
        URL = 'URL', 'URL'
        EMAIL = 'EMAIL', 'Email'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='iocs', null=True, blank=True)
    feed = models.ForeignKey(ThreatFeed, on_delete=models.SET_NULL, null=True, blank=True, related_name='iocs')
    ioc_type = models.CharField(max_length=20, choices=IOCType.choices)
    value = models.CharField(max_length=1000)
    confidence = models.PositiveSmallIntegerField(default=50)
    source = models.CharField(max_length=200, blank=True)
    first_seen_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)


class ThreatCorrelation(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='threat_correlations')
    event = models.ForeignKey(SecurityEvent, on_delete=models.CASCADE, related_name='threat_correlations')
    ioc = models.ForeignKey(IndicatorOfCompromise, on_delete=models.CASCADE, related_name='correlations')
    confidence = models.PositiveSmallIntegerField(default=50)
    detected_at = models.DateTimeField(auto_now_add=True)
