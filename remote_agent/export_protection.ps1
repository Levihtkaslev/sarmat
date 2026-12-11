$ErrorActionPreference = 'Stop'
$destination = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Sarmat-antivirus.json'
$report = [ordered]@{
    format = 'sarmat-antivirus-v1'
    checked_at = [DateTime]::UtcNow.ToString('o')
    provider = 'Microsoft Defender'
    antivirus_enabled = $null
    real_time_protection = $null
    signature_last_updated = $null
    reason = $null
}
try {
    $status = Get-MpComputerStatus
    if ($null -eq $status) { throw 'Defender did not return a status.' }
    $report.antivirus_enabled = $status.AntivirusEnabled
    $report.real_time_protection = $status.RealTimeProtectionEnabled
    if ($status.AntivirusSignatureLastUpdated) {
        $report.signature_last_updated = $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o')
    }
} catch {
    $report.reason = 'Windows did not allow this account to read Microsoft Defender status, or Defender is unavailable.'
}
$report | ConvertTo-Json | Set-Content -LiteralPath $destination -Encoding UTF8
Write-Output "Antivirus report saved to $destination"
