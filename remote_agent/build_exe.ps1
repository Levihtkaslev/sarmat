$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

python -m pip install -r requirements.txt pyinstaller pywin32

python -m PyInstaller `
  --noconfirm `
  --clean `
  --onefile `
  --console `
  --name SarmatAgent `
  --hidden-import win32service `
  --hidden-import win32serviceutil `
  --hidden-import win32event `
  --hidden-import servicemanager `
  windows_service.py

$exe = Join-Path $PSScriptRoot 'dist\SarmatAgent.exe'
if (-not (Test-Path $exe)) {
    throw 'SarmatAgent.exe was not created.'
}

Write-Output "SarmatAgent.exe created: $exe"
Get-Item $exe | Select-Object Name,Length,LastWriteTime
