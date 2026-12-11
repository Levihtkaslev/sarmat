param([Parameter(Mandatory=$true)][string]$PublicKey)
$ErrorActionPreference = 'Stop'
if ($PublicKey -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]+)?$') { throw 'Paste the single ssh-ed25519 public key line.' }
$accountName = 'sarmat-tunnel'
$hostAddress = '192.168.137.1'
$peerAddress = '192.168.137.210'
$port = 2222
$sshDirectory = Join-Path $env:SystemRoot 'System32\OpenSSH'
$sshd = Join-Path $sshDirectory 'sshd.exe'
$keygen = Join-Path $sshDirectory 'ssh-keygen.exe'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from Administrator PowerShell on Acer.'
}
Get-NetIPAddress -IPAddress $hostAddress | Out-Null
Invoke-RestMethod 'http://127.0.0.1:8000/api/health/' -TimeoutSec 5 | Out-Null
if (-not (Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue)) {
    $password = Read-Host 'Choose a new password for the local test account (SSH uses the key)' -AsSecureString
    New-LocalUser -Name $accountName -Password $password -Description 'Sarmat forwarding-only test' | Out-Null
}
$account = Get-LocalUser -Name $accountName
if (-not $account.Enabled -or ((Get-LocalGroupMember -SID 'S-1-5-32-544').SID.Value -contains $account.SID.Value)) {
    throw 'Use an enabled, non-administrator test account.'
}
$directory = Join-Path $env:ProgramData ('SarmatTunnel-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $directory | Out-Null
$acl = Get-Acl -LiteralPath $directory
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', $account.SID.Value)) {
    $rights = if ($sid -eq $account.SID.Value) { 'ReadAndExecute' } else { 'FullControl' }
    $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), $rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $directory -AclObject $acl
$config = Join-Path $directory 'sshd_config'
$keys = Join-Path $directory 'authorized_keys'
$hostKey = Join-Path $env:ProgramData 'ssh\ssh_host_ed25519_key'
if (-not (Test-Path -LiteralPath $hostKey)) {
    & $keygen -A
    if ($LASTEXITCODE) { throw 'Could not generate SSH host keys.' }
}
('from="{0}",restrict,port-forwarding,permitopen="127.0.0.1:8000" {1}' -f $peerAddress, $PublicKey) |
    Set-Content -LiteralPath $keys -Encoding ASCII
@"
Port $port
ListenAddress $hostAddress
HostKey "$($hostKey.Replace('\','/'))"
AuthorizedKeysFile "$($keys.Replace('\','/'))"
AllowUsers $accountName
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
AllowTcpForwarding local
PermitOpen 127.0.0.1:8000
PermitTTY no
MaxSessions 0
AllowAgentForwarding no
X11Forwarding no
"@ | Set-Content -LiteralPath $config -Encoding ASCII
& $sshd -t -f $config
if ($LASTEXITCODE) { throw 'The test SSH configuration failed validation.' }
& $keygen -lf "$hostKey.pub"
$ruleName = 'SarmatTunnel-' + [guid]::NewGuid()
try {
    New-NetFirewallRule -Name $ruleName -DisplayName 'Sarmat temporary monitoring tunnel' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $hostAddress -LocalPort $port -RemoteAddress $peerAddress -Program $sshd | Out-Null
    Write-Output "Ready for Bharat on $hostAddress port $port. Keep this window open."
    & $sshd -D -e -f $config
    if ($LASTEXITCODE) { throw 'The temporary SSH listener stopped with an error.' }
} finally {
    Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
}
