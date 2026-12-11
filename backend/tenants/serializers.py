from rest_framework import serializers

from .models import Subscription, SubscriptionPlan, Tenant, TenantUsage


class TenantSerializer(serializers.ModelSerializer):
    class Meta:
        model = Tenant
        fields = ('id', 'code', 'name', 'status', 'created_at', 'updated_at')
        read_only_fields = ('id', 'created_at', 'updated_at')


class SubscriptionPlanSerializer(serializers.ModelSerializer):
    class Meta:
        model = SubscriptionPlan
        fields = ('id', 'code', 'name', 'monthly_asset_limit', 'monthly_scan_limit', 'ai_request_limit', 'agent_limit', 'is_active')


class SubscriptionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Subscription
        fields = ('id', 'tenant', 'plan', 'status', 'started_at', 'expires_at')
        read_only_fields = ('id', 'started_at')


class TenantUsageSerializer(serializers.ModelSerializer):
    class Meta:
        model = TenantUsage
        fields = ('id', 'tenant', 'period_start', 'assets_used', 'scans_used', 'ai_requests_used', 'agents_used')
