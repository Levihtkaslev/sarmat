import csv
import json

from django.db.models import Exists, OuterRef, Prefetch, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from accounts.models import TenantMembership
from agents.models import Agent
from assets.models import Asset
from audits.models import AuditProject
from findings.models import Finding, FindingEvidence
from incidents.models import RemediationTask
from .models import ComplianceControl, ComplianceFramework, ComplianceGap, ControlAssessment, ControlEvidence


class AuditWorkspace:
    def __init__(self, tenant, audit_id, framework_id):
        self.tenant = tenant
        self.audit = get_object_or_404(AuditProject, id=audit_id, tenant=tenant)
        self.framework = get_object_or_404(
            ComplianceFramework.objects.filter(Q(tenant=tenant) | Q(tenant__isnull=True)),
            id=framework_id,
        )
        self.assets = Asset.objects.filter(tenant=tenant, audit_scopes__audit=self.audit, audit_scopes__included=True).distinct()
        self.findings = Finding.objects.filter(tenant=tenant, asset__in=self.assets)
        self.controls = ComplianceControl.objects.filter(
            framework_version__framework=self.framework, framework_version__is_current=True,
        ).select_related('framework_version').order_by('control_code', 'framework_version__version', 'id')

    def snapshot(self):
        assessments = ControlAssessment.objects.filter(
            tenant=self.tenant, audit=self.audit, control__in=self.controls,
        ).prefetch_related(
            Prefetch('evidence', queryset=ControlEvidence.objects.order_by('id')),
        ).order_by('assessed_at', 'id')
        latest = {assessment.control_id: assessment for assessment in assessments}
        controls = []
        for control in self.controls:
            assessment = latest.get(control.id)
            controls.append({
                'id': str(control.id), 'code': control.control_code, 'title': control.title,
                'version': control.framework_version.version,
                'status': assessment.status if assessment else ControlAssessment.Status.NOT_ASSESSED,
                'notes': assessment.notes if assessment else '',
                'assessed_at': assessment.assessed_at.isoformat() if assessment else None,
                'evidence': [
                    {'reference': item.evidence_reference, 'notes': item.notes}
                    for item in assessment.evidence.all()
                ] if assessment else [],
            })
        now = timezone.now()
        overdue = RemediationTask.objects.filter(
            tenant=self.tenant, finding__in=self.findings, due_at__lt=now,
        ).exclude(status__in=[RemediationTask.Status.COMPLETED, RemediationTask.Status.CANCELLED]).annotate(
            owner_in_tenant=Exists(TenantMembership.objects.filter(tenant=self.tenant, user_id=OuterRef('assigned_to_id'))),
        ).select_related('finding', 'assigned_to').order_by('due_at', 'id')
        gaps = ComplianceGap.objects.filter(
            tenant=self.tenant, audit=self.audit, control__in=self.controls,
        ).select_related('control').order_by('id')
        return {
            'audit': self.audit.name, 'framework': self.framework.name, 'generated_at': now.isoformat(),
            'controls': controls,
            'gaps': [
                {'control': gap.control.control_code, 'description': gap.description, 'status': gap.status}
                for gap in gaps
            ] + [
                {'control': item['code'], 'description': item['notes'] or item['title'], 'status': item['status']}
                for item in controls if item['status'] in (ControlAssessment.Status.PARTIAL, ControlAssessment.Status.NON_COMPLIANT)
            ],
            'overdue': [{
                'title': task.title, 'finding': task.finding.title, 'status': task.status,
                'owner': task.assigned_to.email if task.owner_in_tenant else '',
                'due_at': task.due_at.isoformat(),
            } for task in overdue],
        }

    def finding_evidence(self, finding_id):
        finding = get_object_or_404(self.findings, id=finding_id)
        evidence = FindingEvidence.objects.filter(finding=finding).order_by('-collected_at', 'id').first()
        notes = f'{finding.title} | Severity: {finding.severity} | Status: {finding.status}'
        if evidence:
            notes += f' | Evidence: {evidence.storage_reference}'
        return {'finding_evidence': evidence, 'evidence_reference': f'Finding {finding.id}', 'notes': notes}

    def endpoint_evidence(self, agent_id, asset_id, check):
        agent = get_object_or_404(Agent, id=agent_id, tenant=self.tenant)
        asset = get_object_or_404(self.assets, id=asset_id)
        metadata = agent.metadata if isinstance(agent.metadata, dict) else {}
        health = metadata.get('health')
        health = health if isinstance(health, dict) else {}
        posture = health.get('windows_posture')
        posture = posture if isinstance(posture, dict) else {}
        reading = health.get('endpoint_protection') if check == 'endpoint_protection' else posture.get(check)
        if not isinstance(reading, dict) or not reading:
            raise ValidationError({'check': 'This agent has no report for the selected check.'})
        checked_at = agent.last_seen_at if check == 'endpoint_protection' else posture.get('checked_at')
        if check == 'endpoint_protection' and checked_at:
            checked_at = checked_at.isoformat()
        notes = f'Scoped asset: {asset.name} ({asset.id}) | Agent: {agent.name} | Reported: {checked_at or "Unknown"} | {json.dumps(reading, ensure_ascii=False, sort_keys=True)}'
        return {'evidence_reference': f'Agent {agent.id} / {check}', 'notes': notes}


def snapshot_csv(report):
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="compliance-{report.id}.csv"'
    writer = csv.writer(response)

    def row(*values):
        cells = ['' if value is None else str(value) for value in values]
        writer.writerow(["'" + cell if cell.lstrip().startswith(('=', '+', '-', '@')) or cell.startswith(('\t', '\r', '\n')) else cell for cell in cells])

    snapshot = report.snapshot
    row('Audit', snapshot['audit'], 'Framework', snapshot['framework'], 'Snapshot time', snapshot['generated_at'])
    row('Control', 'Version', 'Title', 'Status', 'Assessment or exception notes', 'Assessed at', 'Evidence references', 'Evidence details')
    for item in snapshot['controls']:
        row(item['code'], item['version'], item['title'], item['status'], item['notes'], item['assessed_at'],
            '\n'.join(evidence['reference'] for evidence in item['evidence']),
            '\n'.join(evidence['notes'] for evidence in item['evidence']))
    row()
    row('Gap control', 'Description', 'Status')
    for gap in snapshot['gaps']:
        row(gap['control'], gap['description'], gap['status'])
    row()
    row('Overdue task', 'Finding', 'Status', 'Owner', 'Due at')
    for task in snapshot['overdue']:
        row(task['title'], task['finding'], task['status'], task['owner'], task['due_at'])
    return response
