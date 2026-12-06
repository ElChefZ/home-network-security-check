# Re-enables the rules disabled by disable-rules.ps1. Needs an administrator PowerShell.
# After reverting, the list is archived so a later run cannot re-enable the same rules again.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $isAdmin) { Write-Host 'Run this from an administrator PowerShell. Nothing was changed.' -ForegroundColor Yellow; exit 1 }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'disabled-rules.txt'
if (-not (Test-Path -LiteralPath $log)) { Write-Host 'Nothing to revert (disabled-rules.txt not found).' -ForegroundColor Yellow; exit 0 }
$n = 0; $failed = 0
Get-Content -LiteralPath $log | Where-Object { $_.Trim() } | Sort-Object -Unique | ForEach-Object {
  $name = $_
  try { Enable-NetFirewallRule -Name $name -ErrorAction Stop; $n++ } catch { $failed++; Write-Host "Failed: $name" -ForegroundColor Red }
}
$archive = Join-Path $here ("disabled-rules.reverted-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
Move-Item -LiteralPath $log -Destination $archive
Write-Host "$n rules re-enabled, $failed failed. List archived as: $archive" -ForegroundColor Green
