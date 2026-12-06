# READ ONLY: looks for credentials left in plain files. Prints the path and the kind of match, never the value.
# Example: powershell -ExecutionPolicy Bypass -File scan-secrets.ps1 -Path C:\Projects
param([Parameter(Mandatory=$true)][string]$Path, [string]$OutFile)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutFile) { $OutFile = Join-Path $here 'secrets-report.txt' }
if (-not (Test-Path -LiteralPath $Path)) { Write-Host "Folder not found: $Path" -ForegroundColor Red; exit 1 }
$Path = (Resolve-Path -LiteralPath $Path).Path
$root = $Path.TrimEnd('\')
$skipDirs = '\\(node_modules|\.git|\.venv|venv|site-packages|__pycache__|\.godot)\\'
$namePat  = '^(\.env.*|.*\.(pem|key|pfx|p12|ppk|kdbx)|id_(rsa|ed25519).*|\.git-credentials|.*client_secret.*\.json|token.*\.json)$'
$textExt  = '\.(py|js|ts|json|ps1|bat|cmd|sh|txt|md|yml|yaml|toml|ini|cfg|cs|xml|config|env.*)$'
$content  = [ordered]@{
  'GitHub token'       = 'gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}'
  'Anthropic API key'  = 'sk-ant-[A-Za-z0-9_-]{20,}'
  'OpenAI API key'     = 'sk-(?!ant-)(proj-)?[A-Za-z0-9_-]{40,}'
  'Stripe live key'    = '(sk|rk)_live_[A-Za-z0-9]{20,}'
  'AWS access key'     = 'AKIA[0-9A-Z]{16}'
  'Google API key'     = 'AIza[0-9A-Za-z_-]{35}'
  'Slack token'        = 'xox[baprs]-[0-9A-Za-z-]{20,}'
  'Private key'        = 'BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY'
}
$gitUrlToken = 'https?://[^/@\s]+:[^/@\s]+@'
function Rel($full) { $full.Substring($root.Length) }
$r = @("Secret scan: $(Get-Date -Format 'yyyy-MM-dd HH:mm')", 'Root: <scanned folder>', '')
$all = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)
$files = @($all | Where-Object { $_.FullName -notmatch $skipDirs -and $_.Length -lt 3MB })
$r += "Files examined: $($files.Count) (under 3 MB, dependency folders skipped)"
$r += "`r`n=== BY FILE NAME ==="
$hits = @($files | Where-Object { $_.Name -match $namePat })
if ($hits.Count) { $hits | ForEach-Object { $r += (Rel $_.FullName) } } else { $r += 'none' }
$r += "`r`n=== BY CONTENT (path and kind only) ==="
$any = $false
foreach ($f in ($files | Where-Object { $_.Name -match $textExt })) {
  foreach ($k in $content.Keys) {
    if (Select-String -LiteralPath $f.FullName -Pattern $content[$k] -CaseSensitive -Quiet -ErrorAction SilentlyContinue) {
      $r += "$(Rel $f.FullName)  ->  $k"; $any = $true
    }
  }
}
if (-not $any) { $r += 'none' }
$r += "`r`n=== GIT REMOTES WITH AN EMBEDDED TOKEN (.git\config) ==="
$gitConfigs = @($all | Where-Object { $_.FullName -match '\\\.git\\config$' })
$anyGit = $false
foreach ($g in $gitConfigs) {
  if (Select-String -LiteralPath $g.FullName -Pattern $gitUrlToken -Quiet -ErrorAction SilentlyContinue) {
    $r += "$(Rel $g.FullName)  ->  credentials inside a remote URL"; $anyGit = $true
  }
}
if (-not $anyGit) { $r += "none ($($gitConfigs.Count) repositories checked)" }
$r += "`r`nFormats covered: GitHub, Anthropic, OpenAI, Stripe live, AWS, Google and Slack tokens; private key headers."
$r += 'Not covered: git history, files over 3 MB, binary files, passwords in free text.'
$r | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Done. Report saved to: $OutFile" -ForegroundColor Green
