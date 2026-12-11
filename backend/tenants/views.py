from django.utils import timezone
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework import permissions, viewsets

from .models import Subscription, SubscriptionPlan, Tenant, TenantUsage
from .serializers import SubscriptionPlanSerializer, SubscriptionSerializer, TenantSerializer, TenantUsageSerializer


class TenantViewSet(viewsets.ModelViewSet):
    queryset = Tenant.objects.all()
    serializer_class = TenantSerializer
    permission_classes = (permissions.AllowAny,)


class SubscriptionPlanViewSet(viewsets.ModelViewSet):
    queryset = SubscriptionPlan.objects.all()
    serializer_class = SubscriptionPlanSerializer
    permission_classes = (permissions.AllowAny,)


class SubscriptionViewSet(viewsets.ModelViewSet):
    queryset = Subscription.objects.select_related('tenant', 'plan')
    serializer_class = SubscriptionSerializer
    permission_classes = (permissions.AllowAny,)


class TenantUsageViewSet(viewsets.ModelViewSet):
    queryset = TenantUsage.objects.select_related('tenant')
    serializer_class = TenantUsageSerializer
    permission_classes = (permissions.AllowAny,)

    @action(detail=False, methods=['get'])
    def summary(self, request):
        tenant_id = request.headers.get('X-Tenant-ID')
        membership = request.user.memberships.filter(tenant_id=tenant_id, is_active=True).select_related('tenant').first() if tenant_id and request.user.is_authenticated else None
        if not membership:
            return Response({'detail': 'X-Tenant-ID is required.'}, status=400)

        subscription = membership.tenant.subscriptions.select_related('plan').filter(status__in=('ACTIVE', 'TRIAL')).order_by('-started_at').first()
        if not subscription:
            return Response({'detail': 'No active subscription.'}, status=403)

        period_start = timezone.now().date().replace(day=1)
        usage = TenantUsage.objects.filter(tenant=membership.tenant, period_start=period_start).first()
        plan = subscription.plan
        return Response({
            'tenant_id': str(membership.tenant_id),
            'plan': plan.name,
            'status': subscription.status,
            'expires_at': subscription.expires_at,
            'limits': {
                'assets': plan.monthly_asset_limit,
                'scans': plan.monthly_scan_limit,
                'ai_requests': plan.ai_request_limit,
                'agents': plan.agent_limit,
            },
            'usage': {
                'assets': usage.assets_used if usage else 0,
                'scans': usage.scans_used if usage else 0,
                'ai_requests': usage.ai_requests_used if usage else 0,
                'agents': usage.agents_used if usage else 0,
            } if usage else {'assets': 0, 'scans': 0, 'ai_requests': 0, 'agents': 0},
        })
