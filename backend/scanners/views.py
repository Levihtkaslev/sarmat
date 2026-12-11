from django.db.models import Q
from rest_framework import permissions, viewsets

from accounts.models import TenantMembership

from .models import ScannerEngine
from .serializers import ScannerEngineSerializer


class ScannerEngineViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = ScannerEngine.objects.all().order_by('name')
    serializer_class = ScannerEngineSerializer
    permission_classes = (permissions.IsAuthenticated,)

    def get_queryset(self):
        tenant_id = self.request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return self.queryset.none()
        membership = TenantMembership.objects.filter(
            user=self.request.user,
            tenant_id=tenant_id,
            is_active=True,
        ).first()
        if not membership:
            return self.queryset.none()
        return self.queryset.filter(Q(tenant__isnull=True) | Q(tenant_id=tenant_id))
