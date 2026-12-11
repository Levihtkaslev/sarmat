from rest_framework import permissions, viewsets
from rest_framework.exceptions import PermissionDenied

from .models import DetectionRule, IndicatorOfCompromise, SecurityAlert, SecurityEvent, ThreatCorrelation, ThreatFeed
from .serializers import (
    DetectionRuleSerializer,
    IndicatorOfCompromiseSerializer,
    SecurityAlertSerializer,
    SecurityEventSerializer,
    ThreatCorrelationSerializer,
    ThreatFeedSerializer,
)


class TenantScopedViewSet(viewsets.ModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)

    def get_tenant(self):
        tenant_id = self.request.headers.get('X-Tenant-ID')
        if not tenant_id:
            return None
        membership = self.request.user.memberships.filter(
            tenant_id=tenant_id,
            is_active=True,
        ).select_related('tenant').first()
        return membership.tenant if membership else None

    def get_queryset(self):
        tenant = self.get_tenant()
        if not tenant:
            return self.queryset.none()
        return self.queryset.filter(tenant=tenant)

    def require_tenant(self):
        tenant = self.get_tenant()
        if not tenant:
            raise PermissionDenied('A valid X-Tenant-ID membership is required.')
        supplied_tenant = self.request.data.get('tenant')
        if supplied_tenant and str(supplied_tenant) != str(tenant.id):
            raise PermissionDenied('The requested tenant does not match your active membership.')
        return tenant

    def perform_create(self, serializer):
        serializer.save(tenant=self.require_tenant())

    def perform_update(self, serializer):
        serializer.save(tenant=self.require_tenant())


class SecurityEventViewSet(TenantScopedViewSet):
    queryset = SecurityEvent.objects.select_related('tenant', 'asset').order_by('-occurred_at')
    serializer_class = SecurityEventSerializer

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        asset = serializer.validated_data.get('asset')
        if asset and asset.tenant_id != tenant.id:
            raise PermissionDenied('The event asset belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        asset = serializer.validated_data.get('asset', serializer.instance.asset)
        if asset and asset.tenant_id != tenant.id:
            raise PermissionDenied('The event asset belongs to a different tenant.')
        serializer.save(tenant=tenant)


class DetectionRuleViewSet(TenantScopedViewSet):
    queryset = DetectionRule.objects.select_related('tenant')
    serializer_class = DetectionRuleSerializer


class SecurityAlertViewSet(TenantScopedViewSet):
    queryset = SecurityAlert.objects.select_related('tenant', 'rule', 'event', 'incident').order_by('-created_at')
    serializer_class = SecurityAlertSerializer

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        event = serializer.validated_data['event']
        incident = serializer.validated_data.get('incident')
        rule = serializer.validated_data.get('rule')
        if event.tenant_id != tenant.id:
            raise PermissionDenied('The alert event belongs to a different tenant.')
        if incident and incident.tenant_id != tenant.id:
            raise PermissionDenied('The linked incident belongs to a different tenant.')
        if rule and rule.tenant_id not in (None, tenant.id):
            raise PermissionDenied('The detection rule belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        event = serializer.validated_data.get('event', serializer.instance.event)
        incident = serializer.validated_data.get('incident', serializer.instance.incident)
        rule = serializer.validated_data.get('rule', serializer.instance.rule)
        if event.tenant_id != tenant.id:
            raise PermissionDenied('The alert event belongs to a different tenant.')
        if incident and incident.tenant_id != tenant.id:
            raise PermissionDenied('The linked incident belongs to a different tenant.')
        if rule and rule.tenant_id not in (None, tenant.id):
            raise PermissionDenied('The detection rule belongs to a different tenant.')
        serializer.save(tenant=tenant)


class ThreatFeedViewSet(TenantScopedViewSet):
    queryset = ThreatFeed.objects.select_related('tenant')
    serializer_class = ThreatFeedSerializer


class IndicatorOfCompromiseViewSet(TenantScopedViewSet):
    queryset = IndicatorOfCompromise.objects.select_related('tenant', 'feed').order_by('-last_seen_at')
    serializer_class = IndicatorOfCompromiseSerializer

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        feed = serializer.validated_data.get('feed')
        if feed and feed.tenant_id not in (None, tenant.id):
            raise PermissionDenied('The threat feed belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        feed = serializer.validated_data.get('feed', serializer.instance.feed)
        if feed and feed.tenant_id not in (None, tenant.id):
            raise PermissionDenied('The threat feed belongs to a different tenant.')
        serializer.save(tenant=tenant)


class ThreatCorrelationViewSet(TenantScopedViewSet):
    queryset = ThreatCorrelation.objects.select_related('tenant', 'event', 'ioc').order_by('-detected_at')
    serializer_class = ThreatCorrelationSerializer

    def perform_create(self, serializer):
        tenant = self.require_tenant()
        event = serializer.validated_data['event']
        ioc = serializer.validated_data['ioc']
        if event.tenant_id != tenant.id:
            raise PermissionDenied('The security event belongs to a different tenant.')
        if ioc.tenant_id not in (None, tenant.id):
            raise PermissionDenied('The indicator belongs to a different tenant.')
        serializer.save(tenant=tenant)

    def perform_update(self, serializer):
        tenant = self.require_tenant()
        event = serializer.validated_data.get('event', serializer.instance.event)
        ioc = serializer.validated_data.get('ioc', serializer.instance.ioc)
        if event.tenant_id != tenant.id:
            raise PermissionDenied('The security event belongs to a different tenant.')
        if ioc.tenant_id not in (None, tenant.id):
            raise PermissionDenied('The indicator belongs to a different tenant.')
        serializer.save(tenant=tenant)
