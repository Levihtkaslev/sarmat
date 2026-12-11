import uuid

from django.db import models

from tenants.models import Tenant


class ScannerEngine(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name='scanner_engines', null=True, blank=True)
    code = models.CharField(max_length=50)
    name = models.CharField(max_length=100)
    version = models.CharField(max_length=50, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        unique_together = ('tenant', 'code')
