# READ ONLY: disk encryption state. Needs administrator.
$out = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'disk.txt'
$r = @("Check: $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$r += "`r`n=== manage-bde -status ==="; $r += (manage-bde -status 2>&1 | Out-String)
$r | Out-File -FilePath $out -Encoding utf8
Write-Host "Done. Saved to: $out" -ForegroundColor Green
Read-Host 'Press Enter to close'
