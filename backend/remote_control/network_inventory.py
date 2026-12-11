import ipaddress
import re
import socket
import subprocess
import sys


LOCAL_NETWORKS = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


class NetworkDiscoveryError(Exception):
    pass


def _is_local_network_address(value):
    try:
        address = ipaddress.ip_address(value)
        return any(address in network for network in LOCAL_NETWORKS)
    except ValueError:
        return False


def parse_windows_arp(output):
    entries = []
    current_interface = ''
    interface_pattern = re.compile(r'^\s*Interface:\s+(\d{1,3}(?:\.\d{1,3}){3})', re.IGNORECASE)
    neighbor_pattern = re.compile(r'^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f:-]+)\s+(\S+)', re.IGNORECASE)

    for line in output.splitlines():
        interface_match = interface_pattern.match(line)
        if interface_match:
            current_interface = interface_match.group(1)
            continue

        neighbor_match = neighbor_pattern.match(line)
        if not neighbor_match:
            continue

        address, mac_address, state = neighbor_match.groups()
        if not _is_local_network_address(address) or mac_address.replace('-', '').replace(':', '') == 'f' * 12:
            continue
        entries.append({
            'ip_address': str(ipaddress.ip_address(address)),
            'mac_address': mac_address.lower(),
            'interface': current_interface,
            'state': state.upper(),
        })

    return entries


def parse_linux_neighbors(output):
    entries = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[-1].upper() in ('FAILED', 'INCOMPLETE'):
            continue

        address = parts[0]
        if not _is_local_network_address(address):
            continue

        interface = parts[parts.index('dev') + 1] if 'dev' in parts and parts.index('dev') + 1 < len(parts) else ''
        mac_address = parts[parts.index('lladdr') + 1].lower() if 'lladdr' in parts and parts.index('lladdr') + 1 < len(parts) else ''
        entries.append({
            'ip_address': str(ipaddress.ip_address(address)),
            'mac_address': mac_address,
            'interface': interface,
            'state': parts[-1].upper(),
        })

    return entries


def _read_neighbor_cache():
    if sys.platform == 'win32':
        command = ['arp', '-a']
    elif sys.platform.startswith('linux'):
        command = ['ip', '-4', 'neigh', 'show']
    else:
        raise NetworkDiscoveryError('Neighbor-cache discovery is not supported on this server operating system.')

    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=3, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise NetworkDiscoveryError("Could not read this server's local neighbor table.") from error

    if sys.platform == 'win32':
        return parse_windows_arp(result.stdout)
    return parse_linux_neighbors(result.stdout)


def _local_interface_entries():
    hostname = socket.gethostname()
    try:
        addresses = socket.getaddrinfo(hostname, None, family=socket.AF_INET)
    except socket.gaierror:
        return []

    entries = []
    for address in {item[4][0] for item in addresses}:
        if _is_local_network_address(address):
            entries.append({
                'ip_address': str(ipaddress.ip_address(address)),
                'name': hostname,
                'mac_address': '',
                'interface': '',
                'state': 'THIS SERVER',
            })
    return entries


def _resolve_hostname(address):
    try:
        return socket.gethostbyaddr(address)[0]
    except OSError:
        return ''


def get_local_network_entries():
    entries_by_ip = {
        entry['ip_address']: entry
        for entry in _local_interface_entries()
    }

    for neighbor in _read_neighbor_cache():
        address = neighbor['ip_address']
        entry = entries_by_ip.get(address, {})
        entries_by_ip[address] = {
            **entry,
            **neighbor,
            'name': entry.get('name') or _resolve_hostname(address),
        }

    return sorted(entries_by_ip.values(), key=lambda entry: tuple(int(part) for part in entry['ip_address'].split('.')))
