from datetime import date

from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.utils import timezone

from .models import Subscription, TenantUsage


class TenantEntitlement:
    def __init__(self, tenant):
        self.tenant = tenant

    def subscription(self):
        return self.tenant.subscriptions.select_related('plan').filter(
            status__in=('ACTIVE', 'TRIAL'),
        ).order_by('-started_at').first()

    def validate_active(self):
        subscription = self.subscription()
        if not subscription:
            raise PermissionDenied('No active Sarmat subscription.')
        if subscription.expires_at and subscription.expires_at <= timezone.now():
            raise PermissionDenied('Sarmat subscription has expired.')

        if self.tenant.status != 'ACTIVE':
            raise PermissionDenied('Tenant is not active.')
        return subscription

    @transaction.atomic
    def increment_usage(self, field, amount=1):
        subscription = self.validate_active()
        period_start = date.today().replace(day=1)
        usage, _ = TenantUsage.objects.get_or_create(
            tenant=self.tenant,
            period_start=period_start,
        )

        plan = subscription.plan
        limit_field = {
            'assets_used': 'monthly_asset_limit',
            'scans_used': 'monthly_scan_limit',
            'ai_requests_used': 'ai_request_limit',
            'agents_used': 'agent_limit',
        }[field]

        limit = getattr(plan, limit_field)
        current = getattr(usage, field)
        if current + amount > limit:
            raise PermissionDenied(f'Monthly {field.replace("_used", "")} limit reached.')

        setattr(usage, field, current + amount)
        usage.save(update_fields=(field,))
        return usage
