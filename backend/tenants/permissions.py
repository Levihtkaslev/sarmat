from rest_framework.permissions import BasePermission

from .entitlements import TenantEntitlement


class ActiveTenantSubscription(BasePermission):
    message = 'No active subscription or tenant entitlement.'

    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False

        tenant_id = request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return False

        membership = request.user.memberships.filter(
            tenant_id=tenant_id,
            is_active=True,
        ).select_related('tenant').first()

        if not membership:
            return False

        request.tenant = membership.tenant
        try:
            TenantEntitlement(membership.tenant).validate_active()
            return True
        except Exception:
            return False
