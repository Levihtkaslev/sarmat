from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class NormalizedFinding:
    finding_type: str
    title: str
    severity: str
    description: str
    evidence: dict


def normalize_nmap_xml(hosts: Iterable[dict]) -> list[NormalizedFinding]:
    findings = []
    for host in hosts:
        address = host.get('address', '')
        hostname = host.get('hostname', '')
        for port in host.get('ports', []):
            port_number = port.get('port')
            protocol = port.get('protocol', 'tcp')
            service = port.get('service', 'unknown')
            state = port.get('state', 'unknown')
            if state != 'open':
                continue
            findings.append(NormalizedFinding(
                finding_type='OPEN_PORT',
                title=f'Exposed network service on {address}:{port_number}',
                severity='MEDIUM',
                description=f'An open {protocol} port was detected for {service} service.',
                evidence={
                    'address': address,
                    'hostname': hostname,
                    'port': port_number,
                    'protocol': protocol,
                    'service': service,
                    'state': state,
                },
            ))
    return findings
