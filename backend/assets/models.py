import uuid

from django.db import models

from tenants.models import Tenant


class AssetType(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='asset_types', null=True, blank=True)
    name = models.CharField(max_length=100)
    code = models.CharField(max_length=50)
    is_active = models.BooleanField(default=True)

    class Meta:
        unique_together = ('tenant', 'code')

    def __str__(self):
        return self.name


class AssetCriticality(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='asset_criticalities', null=True, blank=True)
    name = models.CharField(max_length=50)
    code = models.CharField(max_length=50)
    score = models.PositiveSmallIntegerField(default=1)

    class Meta:
        unique_together = ('tenant', 'code')


class Environment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='environments', null=True, blank=True)
    name = models.CharField(max_length=50)
    code = models.CharField(max_length=50)

    class Meta:
        unique_together = ('tenant', 'code')


class Tag(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='asset_tags')
    name = models.CharField(max_length=100)

    class Meta:
        unique_together = ('tenant', 'name')


class Asset(models.Model):
    class Status(models.TextChoices):
        ACTIVE = 'ACTIVE', 'Active'
        INACTIVE = 'INACTIVE', 'Inactive'
        RETIRED = 'RETIRED', 'Retired'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='assets')
    asset_type = models.ForeignKey(AssetType, on_delete=models.PROTECT, related_name='assets')
    criticality = models.ForeignKey(AssetCriticality, on_delete=models.PROTECT, related_name='assets')
    environment = models.ForeignKey(Environment, on_delete=models.PROTECT, related_name='assets')
    name = models.CharField(max_length=200)
    hostname = models.CharField(max_length=255, blank=True)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.ACTIVE)
    tags = models.ManyToManyField(Tag, related_name='assets', blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('name',)

    def __str__(self):
        return self.name


class AssetAddress(models.Model):
    class AddressType(models.TextChoices):
        IPV4 = 'IPV4', 'IPv4'
        IPV6 = 'IPV6', 'IPv6'
        HOSTNAME = 'HOSTNAME', 'Hostname'
        DOMAIN = 'DOMAIN', 'Domain'
        URL = 'URL', 'URL'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='addresses')
    address_type = models.CharField(max_length=20, choices=AddressType.choices)
    address = models.CharField(max_length=500)


class AssetRelationship(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    source_asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='outgoing_relationships')
    target_asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='incoming_relationships')
    relationship_type = models.CharField(max_length=100)
    created_at = models.DateTimeField(auto_now_add=True)


class AssetHistory(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='history')
    action = models.CharField(max_length=100)
    old_value = models.JSONField(default=dict, blank=True)
    new_value = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
