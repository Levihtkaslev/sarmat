param(
    [Parameter(Mandatory=$true)][string]$AgentId,
    [string]$ApiUrl = "http://127.0.0.1:8000",
    [string]$InstallDir = "$env:ProgramFiles\Sarmat Agent"
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this installer in an Administrator PowerShell window."
}

$secureToken = Read-Host "Enter the one-time agent token" -AsSecureString
$tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
try {
    $agentToken = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer)
}

if (-not $agentToken) {
    throw "An agent token is required."
}
if ($ApiUrl -notmatch '^https://[^/\s]+(?:/|$)' -and $ApiUrl -notmatch '^http://(localhost|127\.0\.0\.1)(:\d+)?(?:/|$)') {
    throw "Use HTTPS for non-local Sarmat servers."
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path "$PSScriptRoot\target_agent.py" -Destination $InstallDir -Force
Copy-Item -Path "$PSScriptRoot\endpoint_health.py" -Destination $InstallDir -Force
Copy-Item -Path "$PSScriptRoot\windows_posture.py" -Destination $InstallDir -Force

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if (-not $winget) {
        throw "Python is required. Install Python 3.12, then rerun this installer."
    }
    winget install --exact --id Python.Python.3.12 --scope machine --accept-package-agreements --accept-source-agreements
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) {
        throw "Python 3.12 was installed but is not available in this terminal. Close all terminals and rerun the installer."
    }
}

python -m venv "$InstallDir\.venv"
& "$InstallDir\.venv\Scripts\python.exe" -m pip install --upgrade pip
& "$InstallDir\.venv\Scripts\python.exe" -m pip install -r "$PSScriptRoot\requirements.txt"

$configPath = Join-Path $InstallDir "agent-config.json"
@{
    api_url = $ApiUrl.TrimEnd('/')
    agent_id = $AgentId
    agent_token = $agentToken
} | ConvertTo-Json | Set-Content -Path $configPath -Encoding UTF8

$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $configPath /inheritance:r /grant:r "$($identity):(R)" "SYSTEM:(F)" "Administrators:(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
    Remove-Item -LiteralPath $configPath -Force
    throw "Could not restrict permissions on the agent credential file."
}
$agentToken = $null

$batPath = Join-Path $InstallDir "start-agent.bat"
@"
@echo off
set "SARMAT_AGENT_CONFIG=$configPath"
"$InstallDir\.venv\Scripts\python.exe" "$InstallDir\target_agent.py"
"@ | Set-Content -Path $batPath -Encoding ASCII

$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument ('/d /c ""{0}""' -f $batPath)
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "SarmatTargetAgent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Start-ScheduledTask -TaskName "SarmatTargetAgent"
Write-Output "Sarmat Target Agent installed and started."
