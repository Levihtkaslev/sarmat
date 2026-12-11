import json
import platform
import subprocess
import sys
from datetime import datetime, timezone


def _read_check(command, timeout=8):
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f'{command} | ConvertTo-Json -Compress -Depth 4'
    )
    try:
        result = subprocess.run(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
            capture_output=True,
            encoding='utf-8',
            check=True,
            timeout=timeout,
        )
        value = json.loads(result.stdout)
    except OSError:
        return {'reason': 'PowerShell is unavailable.'}
    except subprocess.TimeoutExpired:
        return {'reason': 'The check timed out.'}
    except subprocess.CalledProcessError:
        return {'reason': 'Windows could not complete this check. Check agent permissions and feature availability.'}
    except (ValueError, UnicodeError):
        return {'reason': 'Windows returned an unreadable result.'}
    return value if isinstance(value, dict) else {'reason': 'Windows returned an unexpected result.'}


def collect_windows_posture():
    if platform.system() != 'Windows':
        return None

    major, minor, build = sys.getwindowsversion().platform_version
    operating_system = {'name': 'Windows', 'version': f'{major}.{minor}', 'build': str(build)}
    firewall = _read_check(
        '$profiles = Get-NetFirewallProfile -PolicyStore ActiveStore; '
        '$values = @{}; foreach ($name in @("Domain", "Private", "Public")) { '
        '$profile = $profiles | Where-Object Name -eq $name; '
        'if ($null -ne $profile) { $values[$name] = [string]$profile.Enabled } }; '
        '@{profiles = $values}'
    )
    bitlocker = _read_check(
        '$volume = Get-BitLockerVolume -MountPoint $env:SystemDrive; '
        'if ($null -eq $volume) { throw "System volume unavailable" }; '
        '@{drive = $volume.MountPoint; protection = [string]$volume.ProtectionStatus; '
        'volume_status = [string]$volume.VolumeStatus}'
    )
    updates = _read_check(
        '$session = New-Object -ComObject Microsoft.Update.Session; '
        '$searcher = $session.CreateUpdateSearcher(); $searcher.Online = $false; '
        '$result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type=\'Software\'"); '
        'if ($result.ResultCode -ne 2) { throw "Local update search incomplete" }; '
        '@{count = [int]$result.Updates.Count}',
        timeout=15,
    )
    return {
        'checked_at': datetime.now(timezone.utc).isoformat(),
        'operating_system': operating_system,
        'firewall': firewall,
        'bitlocker': bitlocker,
        'updates': updates,
    }
