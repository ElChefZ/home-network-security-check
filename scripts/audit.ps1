# Home network security check - READ ONLY. Changes nothing.
param([string]$OutFile, [switch]$RedactIPs)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutFile) { $OutFile = Join-Path $here 'report.txt' }
function Sec($t){ "`r`n=== $t ===" }
function Try-Run($sb){ try { & $sb | Out-String -Width 200 } catch { "ERROR / no permission: $($_.Exception.Message)" } }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
$r = @()
$r += "Audit: $(Get-Date -Format 'yyyy-MM-dd HH:mm') | Admin: $isAdmin"
$r += Sec 'SYSTEM'; $r += Try-Run { Get-CimInstance Win32_OperatingSystem | Select Caption,Version,BuildNumber,LastBootUpTime | fl }
$r += Sec 'LATEST UPDATES'; $r += Try-Run { Get-HotFix | Sort InstalledOn -Desc | Select -First 5 HotFixID,InstalledOn | ft }
$r += Sec 'FIREWALL PROFILES'; $r += Try-Run { Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ft }
$r += Sec 'NETWORK CATEGORY'; $r += Try-Run { Get-NetConnectionProfile | Select InterfaceAlias,NetworkCategory,IPv4Connectivity | ft }
$r += Sec 'GATEWAY AND DNS'; $r += Try-Run { Get-NetIPConfiguration | ? {$_.IPv4DefaultGateway} | Select InterfaceAlias,@{n='IPv4';e={$_.IPv4Address.IPAddress}},@{n='Gateway';e={$_.IPv4DefaultGateway.NextHop}},@{n='DNS';e={$_.DNSServer.ServerAddresses -join ', '}} | fl }
$r += Sec 'TCP PORTS LISTENING OUTSIDE LOCALHOST'; $r += Try-Run { Get-NetTCPConnection -State Listen | ? { $_.LocalAddress -notin '127.0.0.1','::1' } | Select LocalAddress,LocalPort,@{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Sort LocalPort -Unique | ft }
$r += Sec 'UDP PORTS OUTSIDE LOCALHOST'; $r += Try-Run { Get-NetUDPEndpoint | ? { $_.LocalAddress -notin '127.0.0.1','::1' } | Select LocalPort,@{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Sort LocalPort -Unique | ft }
$r += Sec 'INBOUND ALLOW RULES (enabled, profile Public or Any)'; $r += Try-Run { Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | ? { $_.Profile -match 'Public|Any' } | Select DisplayName,Profile | Sort DisplayName -Unique | ft }
$r += Sec 'SMB SHARES'; $r += Try-Run { Get-SmbShare | Select Name,Path,Description | ft }
$r += Sec 'SMB1'; $r += Try-Run { Get-SmbServerConfiguration | Select EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature | fl }
$r += Sec 'REMOTE DESKTOP (0 = ON, 1 = off)'; $r += Try-Run { (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections }
$r += Sec 'REMOTE ACCESS SERVICES'; $r += Try-Run { Get-Service sshd,TermService,RemoteRegistry,WinRM,Tailscale -ErrorAction SilentlyContinue | Select Name,Status,StartType | ft }
$r += Sec 'DEFENDER'; $r += Try-Run { Get-MpComputerStatus | Select AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge,QuickScanAge | fl }
$r += Sec 'UAC (1 = on)'; $r += Try-Run { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA }
$r += Sec 'DISK ENCRYPTION (needs administrator)'; $r += Try-Run { if ($isAdmin) { manage-bde -status 2>&1 } else { 'Not checked: run check-disk.bat as administrator.' } }
$r += Sec 'LOCAL ACCOUNTS'; $r += Try-Run { Get-LocalUser | Select Name,Enabled,PasswordRequired | ft }
$r += Sec 'SSH KEYS (name and whether a passphrase is set; never the content)'
$ssh = Join-Path $env:USERPROFILE '.ssh'
if (Test-Path $ssh) {
  $found = $false
  Get-ChildItem $ssh -File | ? { $_.Extension -ne '.pub' -and $_.Name -notmatch 'known_hosts|config|authorized_keys' } | % {
    $first = Get-Content $_.FullName -TotalCount 1 -ErrorAction SilentlyContinue
    if ($first -match 'PRIVATE KEY') {
      $found = $true
      if (Get-Command ssh-keygen -ErrorAction SilentlyContinue) {
        $null = & ssh-keygen -y -P '""' -f $_.FullName 2>$null
        $st = if ($LASTEXITCODE -eq 0) { 'NO PASSPHRASE' } else { 'passphrase set' }
      } else { $st = 'passphrase not checked (ssh-keygen missing)' }
      $r += "$($_.Name): private key, $st"
    }
  }
  if (-not $found) { $r += 'no private keys found' }
} else { $r += '.ssh folder does not exist' }
$r += Sec 'GIT CREDENTIAL HELPER'
if (Get-Command git -ErrorAction SilentlyContinue) { $r += Try-Run { git config --global credential.helper } } else { $r += 'git not on PATH' }
# Redact before saving: current user, PC name, other local account names, and (optionally) private IPs
function Mask([string]$t, [string]$value, [string]$label) {
  if (-not $value -or $value.Length -lt 2) { return $t }
  $p = [regex]::Escape($value)
  if ($value.Length -lt 4) { $p = "(?<![A-Za-z0-9])$p(?![A-Za-z0-9])" }
  return [regex]::Replace($t, $p, $label, 'IgnoreCase')
}
$text = ($r -join "`r`n")
$text = Mask $text $env:USERNAME '<user>'
$text = Mask $text $env:COMPUTERNAME '<pc>'
$builtin = 'Administrator','Guest','DefaultAccount','WDAGUtilityAccount'
$i = 0
try {
  Get-LocalUser | Where-Object { $builtin -notcontains $_.Name -and $_.Name -ne $env:USERNAME } | ForEach-Object {
    $i++; $text = Mask $text $_.Name "<account-$i>"
  }
} catch { }
if ($RedactIPs) {
  $text = [regex]::Replace($text, '\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b', '<private-ip>')
}
$text | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Done. Report saved to: $OutFile" -ForegroundColor Green
