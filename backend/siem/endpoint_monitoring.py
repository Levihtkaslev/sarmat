from .models import SecurityAlert, SecurityEvent


ENDPOINT_SOURCE = 'SARMAT_ENDPOINT'
CONTROL_LABELS = {
    'antivirus': 'Antivirus',
    'real_time_protection': 'Real-time protection',
    'firewall_domain': 'Domain firewall',
    'firewall_private': 'Private firewall',
    'firewall_public': 'Public firewall',
    'bitlocker': 'BitLocker protection on the system drive',
}


def _mapping(value):
    return value if isinstance(value, dict) else {}


def record_endpoint_changes(agent, heartbeat):
    details = _mapping(heartbeat.details)
    protection = _mapping(details.get('endpoint_protection'))
    posture = _mapping(details.get('windows_posture'))
    profiles = _mapping(_mapping(posture.get('firewall')).get('profiles'))
    bitlocker = _mapping(posture.get('bitlocker'))
    windows_enabled = {'True': True, 'False': False}
    values = {
        'antivirus': protection.get('antivirus_enabled'),
        'real_time_protection': protection.get('real_time_protection'),
        'firewall_domain': windows_enabled.get(str(profiles.get('Domain'))),
        'firewall_private': windows_enabled.get(str(profiles.get('Private'))),
        'firewall_public': windows_enabled.get(str(profiles.get('Public'))),
        'bitlocker': {'On': True, 'Off': False}.get(str(bitlocker.get('protection'))),
    }
    baseline = _mapping(agent.metadata.get('endpoint_monitoring')).copy()
    for control, enabled in values.items():
        if type(enabled) is not bool or baseline.get(control) is enabled:
            continue
        prior = baseline.get(control)
        baseline[control] = enabled
        if prior is None and enabled:
            continue
        label = CONTROL_LABELS[control]
        title = f'{label} {"restored" if enabled else "disabled"}'
        severity = 'INFORMATIONAL' if enabled else 'HIGH' if control in ('antivirus', 'real_time_protection') else 'MEDIUM'
        payload = {
            'agent_id': str(agent.id),
            'agent_name': agent.name,
            'control': control,
            'enabled': enabled,
            'title': title,
        }
        event = SecurityEvent.objects.create(
            tenant_id=agent.tenant_id,
            source=ENDPOINT_SOURCE,
            event_type='ENDPOINT_PROTECTION_RESTORED' if enabled else 'ENDPOINT_PROTECTION_DISABLED',
            occurred_at=heartbeat.received_at,
            severity=severity,
            normalized_payload=payload,
        )
        if not enabled:
            SecurityAlert.objects.create(
                tenant_id=agent.tenant_id, event=event, title=title, severity=severity, details=payload,
            )
    return baseline
