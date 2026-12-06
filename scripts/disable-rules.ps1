# Disables (does NOT delete) inbound firewall allow rules that match the given name patterns.
# Undo with revert-rules.ps1. Needs an administrator PowerShell.
# Example: powershell -ExecutionPolicy Bypass -File disable-rules.ps1 -Patterns "*Torrent*,Old Game"
# Safety: refuses patterns that are only wildcards, never touches Core Networking rules,
# and needs -Force to disable more than 15 rules in one run.
param([Parameter(Mandatory=$true)][string[]]$Patterns, [switch]$Force)
$MaxRules = 15
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $isAdmin) { Write-Host 'Run this from an administrator PowerShell. Nothing was changed.' -ForegroundColor Yellow; exit 1 }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Patterns = @($Patterns | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
# Literal characters = what is left after removing [bracket sets], wildcards and spaces
$tooBroad = @($Patterns | Where-Object { (($_ -replace '\[[^\]]*\]', '') -replace '[\*\?\[\]\s]', '').Length -lt 3 })
if ($Patterns.Count -eq 0 -or $tooBroad.Count -gt 0) {
  Write-Host "Refused: pattern too broad ($($tooBroad -join ', ')). Each pattern needs at least 3 literal characters. Nothing was changed." -ForegroundColor Yellow
  exit 1
}
$log = Join-Path $here 'disabled-rules.txt'
$matched = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { $n = $_.DisplayName; $Patterns | Where-Object { $n -like $_ } })
$core = @($matched | Where-Object { $_.Group -eq '@FirewallAPI.dll,-25000' -or $_.DisplayName -like 'Core Networking*' })
$coreNames = @($core | ForEach-Object { $_.Name })
$rules = @($matched | Where-Object { $coreNames -notcontains $_.Name })
if ($core.Count -gt 0) { Write-Host "Skipped $($core.Count) Core Networking rule(s): this script never disables them." -ForegroundColor Yellow }
if ($rules.Count -eq 0) { Write-Host 'No enabled rule matches. Nothing was changed.' -ForegroundColor Yellow; exit 0 }
if ($rules.Count -gt $MaxRules -and -not $Force) {
  Write-Host "Refused: $($rules.Count) rules match, more than the limit of $MaxRules. Narrow the patterns, or add -Force. Nothing was changed." -ForegroundColor Yellow
  exit 1
}
Write-Host "Rules that will be DISABLED ($($rules.Count)):`n" -ForegroundColor Cyan
$rules | Sort-Object DisplayName | Format-Table DisplayName,Profile -AutoSize | Out-String | Write-Host
$ok = Read-Host 'Confirm? (Y/N)'
if ($ok -notmatch '^[yY]') { Write-Host 'Cancelled. Nothing was changed.'; exit 0 }
$rules | ForEach-Object { $_.Name } | Out-File -FilePath $log -Encoding ascii -Append
try { $rules | Disable-NetFirewallRule -ErrorAction Stop; Write-Host "`n$($rules.Count) rules disabled. Names saved to: $log" -ForegroundColor Green }
catch { Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
