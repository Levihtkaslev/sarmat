param(
    [switch]$RunServer
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

& .\.venv\Scripts\python.exe manage.py collectstatic --noinput
& .\.venv\Scripts\python.exe manage.py migrate
& .\.venv\Scripts\python.exe manage.py seed_permissions
& .\.venv\Scripts\python.exe manage.py seed_asset_catalogs
& .\.venv\Scripts\python.exe manage.py seed_ai_catalog
& .\.venv\Scripts\python.exe manage.py seed_compliance_frameworks
& .\.venv\Scripts\python.exe manage.py seed_report_templates
& .\.venv\Scripts\python.exe manage.py seed_risk_levels
& .\.venv\Scripts\python.exe manage.py seed_scanners
& .\.venv\Scripts\python.exe manage.py seed_siem_catalog
& .\.venv\Scripts\python.exe manage.py seed_subscription_plans
& .\.venv\Scripts\python.exe manage.py check
& .\.venv\Scripts\python.exe manage.py check_production_readiness

if ($RunServer) {
    & .\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
}
