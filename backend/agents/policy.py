from datetime import timedelta
from uuid import UUID

from django.db import IntegrityError, transaction
from django.db.models import OuterRef, Prefetch, Subquery
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import permissions, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response

from .models import Agent, AgentHeartbeat, EndpointPolicy, EndpointResponse


CHECKS = {
    'antivirus': 'Antivirus enabled',
    'real_time': 'Real-time protection enabled',
    'firewall': 'All Windows firewall profiles enabled',
    'bitlocker': 'System drive BitLocker protection on',
    'updates': 'No pending updates in the local catalog',
}
RESPONSE_ACTIONS = {
    'RESTORE_PROTECTION': 'Restore endpoint protection',
    'REVIEW_FIREWALL': 'Review Windows firewall configuration',
    'REVIEW_ENCRYPTION': 'Review system drive encryption',
    'APPLY_UPDATES': 'Apply approved software updates',
}


def evaluate_agent(agent, checks, now):
    fresh_heartbeat = (
        agent.status == Agent.Status.ACTIVE and agent.reported_at
        and now - agent.reported_at < timedelta(minutes=3)
    )
    health = mapping(agent.reported_health) if fresh_heartbeat else {}
    protection = mapping(health.get('endpoint_protection'))
    posture = mapping(health.get('windows_posture'))
    try:
        checked_at = parse_datetime(str(posture.get('checked_at')))
    except ValueError:
        checked_at = None
    if not checked_at or timezone.is_naive(checked_at) or not now - timedelta(minutes=30) < checked_at <= now + timedelta(minutes=2):
        posture = {}
    profiles = mapping(mapping(posture.get('firewall')).get('profiles'))
    profile_values = [profiles.get(name) for name in ('Domain', 'Private', 'Public')]
    lock = mapping(posture.get('bitlocker')).get('protection')
    updates = mapping(posture.get('updates')).get('count')
    values = {
        'antivirus': protection.get('antivirus_enabled'),
        'real_time': protection.get('real_time_protection'),
        'firewall': False if 'False' in profile_values else True if all(value == 'True' for value in profile_values) else None,
        'bitlocker': True if lock == 'On' else False if lock == 'Off' else None,
        'updates': updates == 0 if type(updates) is int and updates >= 0 else None,
    }
    results = {check: 'MET' if values[check] is True else 'UNMET' if values[check] is False else 'UNKNOWN' for check in checks}
    outcome = 'UNMET' if 'UNMET' in results.values() else 'UNKNOWN' if 'UNKNOWN' in results.values() else 'MET'
    return {'id': agent.id, 'name': agent.name, 'status': outcome, 'checks': results}


def mapping(value):
    return value if isinstance(value, dict) else {}


class PolicyAccess:
    permission_classes = (permissions.IsAuthenticated,)

    def tenant(self):
        try:
            tenant_id = UUID(self.request.headers.get('X-Tenant-ID', ''))
        except ValueError:
            raise PermissionDenied('Select a valid organization.') from None
        membership = self.request.user.memberships.filter(tenant_id=tenant_id, is_active=True).select_related('tenant').first()
        if not membership:
            raise PermissionDenied('Active organization membership is required.')
        return membership.tenant

    def require_admin(self):
        if not self.request.user.is_staff:
            raise PermissionDenied('An organization member with administrator access is required.')


class PolicyInput(serializers.Serializer):
    name = serializers.CharField(max_length=120)
    agents = serializers.ListField(child=serializers.UUIDField(), allow_empty=False)
    checks = serializers.ListField(child=serializers.ChoiceField(choices=CHECKS), allow_empty=False, max_length=len(CHECKS))


class ResponseInput(serializers.Serializer):
    agent = serializers.UUIDField()
    action = serializers.ChoiceField(choices=RESPONSE_ACTIONS)
    tool = serializers.CharField(max_length=100)
    reason = serializers.CharField(max_length=4000)


class ResponseTransition(serializers.Serializer):
    status = serializers.ChoiceField(choices=['APPROVED', 'REJECTED', 'SUCCEEDED', 'FAILED'])
    notes = serializers.CharField(max_length=4000)
    reference = serializers.CharField(max_length=300, required=False)

    def validate(self, attrs):
        if attrs['status'] in ('SUCCEEDED', 'FAILED') and not attrs.get('reference'):
            raise ValidationError({'reference': 'Enter the ticket or result reference from the endpoint tool.'})
        return attrs


class EndpointPolicyViewSet(PolicyAccess, viewsets.ViewSet):
    def devices(self, tenant):
        heartbeat = AgentHeartbeat.objects.filter(agent_id=OuterRef('id')).order_by('-received_at', '-id')
        return Agent.objects.filter(tenant=tenant).annotate(
            reported_at=Subquery(heartbeat.values('received_at')[:1]),
            reported_health=Subquery(heartbeat.values('details')[:1]),
        )

    def list(self, request):
        tenant = self.tenant()
        agents = self.devices(tenant)
        policies = EndpointPolicy.objects.filter(tenant=tenant).prefetch_related(Prefetch('agents', queryset=agents))
        return Response({
            'can_administer': request.user.is_staff,
            'checks': CHECKS,
            'response_actions': RESPONSE_ACTIONS,
            'agents': list(Agent.objects.filter(tenant=tenant).values('id', 'name')),
            'policies': [self.policy_data(policy, policy.agents.all()) for policy in policies],
        })

    def policy_data(self, policy, agents):
        now = timezone.now()
        return {
            'id': policy.id, 'name': policy.name, 'checks': policy.checks,
            'agents': [evaluate_agent(agent, policy.checks, now) for agent in agents],
        }

    def create(self, request):
        return self.save_policy(request)

    def update(self, request, pk=None):
        return self.save_policy(request, pk)

    def save_policy(self, request, pk=None):
        tenant = self.tenant()
        self.require_admin()
        form = PolicyInput(data=request.data)
        form.is_valid(raise_exception=True)
        values = form.validated_data
        agent_ids = set(values['agents'])
        agents = list(Agent.objects.filter(tenant=tenant, id__in=agent_ids))
        if len(agents) != len(agent_ids):
            raise ValidationError({'agents': 'Select agents from this organization.'})
        try:
            with transaction.atomic():
                policy = get_object_or_404(EndpointPolicy.objects.select_for_update(), tenant=tenant, pk=pk) if pk else EndpointPolicy(tenant=tenant)
                policy.name = values['name']
                policy.checks = list(dict.fromkeys(values['checks']))
                policy.save()
                policy.agents.set(agents)
        except IntegrityError:
            raise ValidationError({'name': 'A policy with this name already exists.'}) from None
        devices = self.devices(tenant).filter(endpoint_policies=policy)
        return Response(self.policy_data(policy, devices), status=status.HTTP_200_OK if pk else status.HTTP_201_CREATED)


class EndpointResponseSerializer(serializers.ModelSerializer):
    class Meta:
        model = EndpointResponse
        fields = ('id', 'agent', 'agent_name', 'action', 'tool', 'reason', 'status', 'history', 'created_at')


class EndpointResponseViewSet(PolicyAccess, viewsets.ReadOnlyModelViewSet):
    serializer_class = EndpointResponseSerializer

    def get_queryset(self):
        return EndpointResponse.objects.filter(tenant=self.tenant())

    def create(self, request):
        tenant = self.tenant()
        form = ResponseInput(data=request.data)
        form.is_valid(raise_exception=True)
        values = form.validated_data
        agent = get_object_or_404(Agent, tenant=tenant, id=values['agent'])
        item = EndpointResponse.objects.create(
            tenant=tenant, agent=agent, agent_name=agent.name, requested_by=request.user,
            action=values['action'], tool=values['tool'], reason=values['reason'],
            history=[self.entry('REQUESTED', values['reason'])],
        )
        return Response(self.get_serializer(item).data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=['post'])
    @transaction.atomic
    def transition(self, request, pk=None):
        self.require_admin()
        item = get_object_or_404(self.get_queryset().select_for_update(), pk=pk)
        form = ResponseTransition(data=request.data)
        form.is_valid(raise_exception=True)
        values = form.validated_data
        allowed = {'REQUESTED': ['APPROVED', 'REJECTED'], 'APPROVED': ['SUCCEEDED', 'FAILED']}
        if values['status'] not in allowed.get(item.status, []):
            return Response({'detail': 'This response cannot move to the selected status.'}, status=status.HTTP_409_CONFLICT)
        item.status = values['status']
        item.history = [*item.history, self.entry(item.status, values['notes'], values.get('reference', ''))]
        item.save(update_fields=['status', 'history'])
        return Response(self.get_serializer(item).data)

    def entry(self, state, notes, reference=''):
        return {
            'status': state, 'actor': self.request.user.email, 'at': timezone.now().isoformat(),
            'notes': notes, 'reference': reference,
        }
