import json
import platform
import plistlib
import shutil
import subprocess
from pathlib import Path


def collect_endpoint_protection(system=None):
    operating_system = system or platform.system()
    if operating_system == 'Windows':
        return _collect_windows_defender()
    if operating_system == 'Linux':
        return _collect_linux_clamav()
    if operating_system == 'Darwin':
        return _collect_macos_xprotect()
    return {
        'provider': None,
        'status': 'UNKNOWN',
        'real_time_protection': 'UNKNOWN',
        'reason': f'Protection status collection is not supported on {operating_system}.',
    }


def _collect_windows_defender():
    command = (
        '$s = Get-MpComputerStatus -ErrorAction Stop | '
        'Select-Object AntivirusEnabled,RealTimeProtectionEnabled,'
        'AntivirusSignatureVersion,AntivirusSignatureLastUpdated; '
        '$s | ConvertTo-Json -Compress'
    )
    try:
        result = subprocess.run(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        status = json.loads(result.stdout)
    except FileNotFoundError:
        return _unavailable('Microsoft Defender', 'PowerShell is unavailable.')
    except subprocess.TimeoutExpired:
        return _unavailable('Microsoft Defender', 'Defender status query timed out.')
    except subprocess.CalledProcessError:
        return _unavailable('Microsoft Defender', 'Defender status query failed.')
    except json.JSONDecodeError:
        return _unavailable('Microsoft Defender', 'Defender returned invalid status data.')

    antivirus_enabled = status.get('AntivirusEnabled') is True
    real_time_enabled = status.get('RealTimeProtectionEnabled') is True
    return {
        'provider': 'Microsoft Defender',
        'status': 'PROTECTED' if antivirus_enabled and real_time_enabled else 'DEGRADED',
        'installed': True,
        'antivirus_enabled': antivirus_enabled,
        'real_time_protection': real_time_enabled,
        'signature_version': status.get('AntivirusSignatureVersion'),
        'signature_last_updated': status.get('AntivirusSignatureLastUpdated'),
    }


def _collect_linux_clamav():
    scanner_path = shutil.which('clamscan')
    daemon_path = shutil.which('clamd')
    on_access_path = shutil.which('clamonacc')
    if not scanner_path and not daemon_path:
        return {
            'provider': 'ClamAV',
            'status': 'NOT_DETECTED',
            'installed': False,
            'real_time_protection': 'UNKNOWN',
            'reason': 'ClamAV scanner binaries were not found.',
        }

    daemon_active = _clamav_daemon_active()
    on_access_active = _clamav_on_access_active() if on_access_path else False
    real_time_protection = (
        True if daemon_active is True and on_access_active is True
        else False if daemon_active is False or on_access_active is False
        else None
    )
    return {
        'provider': 'ClamAV',
        'status': 'PROTECTED' if real_time_protection is True else 'DEGRADED' if real_time_protection is False else 'UNKNOWN',
        'installed': True,
        'scanner_available': bool(scanner_path or daemon_path),
        'daemon_active': daemon_active,
        'on_access_scanner_available': bool(on_access_path),
        'on_access_scanner_active': on_access_active,
        'real_time_protection': real_time_protection,
    }


def _clamav_daemon_active():
    systemctl = shutil.which('systemctl')
    if not systemctl:
        return None
    for service in ('clamav-daemon', 'clamd'):
        try:
            result = subprocess.run(
                [systemctl, 'is-active', '--quiet', service],
                check=False,
                capture_output=True,
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            return None
        if result.returncode == 0:
            return True
    return False


def _clamav_on_access_active():
    pgrep = shutil.which('pgrep')
    if not pgrep:
        return None
    try:
        result = subprocess.run(
            [pgrep, '-x', 'clamonacc'],
            check=False,
            capture_output=True,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return None
    return result.returncode == 0


def _collect_macos_xprotect():
    paths = (
        Path('/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist'),
        Path('/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist'),
    )
    for path in paths:
        if path.is_file():
            try:
                with path.open('rb') as plist_file:
                    metadata = plistlib.load(plist_file)
            except (OSError, plistlib.InvalidFileException):
                return _unavailable('Apple XProtect', 'XProtect version metadata could not be read.')
            return {
                'provider': 'Apple XProtect',
                'status': 'PRESENT',
                'installed': True,
                'real_time_protection': 'UNKNOWN',
                'version': metadata.get('CFBundleShortVersionString'),
            }
    return {
        'provider': 'Apple XProtect',
        'status': 'UNKNOWN',
        'installed': None,
        'real_time_protection': 'UNKNOWN',
        'reason': 'XProtect status could not be verified on this macOS version.',
    }


def _unavailable(provider, reason):
    return {
        'provider': provider,
        'status': 'UNKNOWN',
        'real_time_protection': 'UNKNOWN',
        'reason': reason,
    }
