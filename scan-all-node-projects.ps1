param(
  [string[]]$Roots
)

$ErrorActionPreference = "SilentlyContinue"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$singleScanner = Join-Path $scriptDir "scan-axios-attack.ps1"

if (-not (Test-Path $singleScanner -PathType Leaf)) {
  Write-Host "[ERROR] Missing scanner: $singleScanner" -ForegroundColor Red
  exit 3
}

$runningOnWindows = $false
if ($PSVersionTable.PSEdition -eq "Desktop") {
  $runningOnWindows = $true
}
else {
  $runningOnWindows = [bool]$IsWindows
}

if (-not $Roots -or $Roots.Count -eq 0) {
  if ($runningOnWindows) {
    $Roots = Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Root }
  }
  else {
    $Roots = @("/")
  }
}

function Write-Info {
  param([string]$Message)
  Write-Host $Message -ForegroundColor Cyan
}

function Write-Ok {
  param([string]$Message)
  Write-Host $Message -ForegroundColor Green
}

function Write-Warn {
  param([string]$Message)
  Write-Host $Message -ForegroundColor Yellow
}

function Write-Bad {
  param([string]$Message)
  Write-Host $Message -ForegroundColor Red
}

Write-Info "[*] Axios Machine-Wide Node Scanner"
Write-Info "[*] Roots: $($Roots -join ', ')"

$projectSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

foreach ($root in $Roots) {
  if (-not (Test-Path $root -PathType Container)) {
    Write-Warn "[-] Skipping missing root: $root"
    continue
  }

  Write-Info "[*] Discovering Node projects under: $root"

  $packageFiles = Get-ChildItem -Path $root -Recurse -File -Filter "package.json" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '[\\/](node_modules|\.git|\.cache)([\\/]|$)' }

  foreach ($file in $packageFiles) {
    [void]$projectSet.Add($file.DirectoryName)
  }
}

$projects = $projectSet | Sort-Object
$totalProjects = $projects.Count

if ($totalProjects -eq 0) {
  Write-Warn "[!] No Node projects were found."
  exit 0
}

Write-Info "[*] Found $totalProjects project(s). Starting scan..."

$cleanCount = 0
$potentialCount = 0
$compromisedCount = 0
$errorCount = 0
$index = 0

foreach ($projectDir in $projects) {
  $index++
  Write-Info ""
  Write-Info "[*] ($index/$totalProjects) Scanning: $projectDir"

  & $singleScanner -TargetPath $projectDir
  $scanExit = $LASTEXITCODE

  switch ($scanExit) {
    0 { $cleanCount++ }
    1 { $potentialCount++ }
    2 { $compromisedCount++ }
    default { $errorCount++ }
  }
}

Write-Info ""
Write-Info "===== MACHINE SUMMARY ====="
Write-Ok "[OK] CLEAN projects: $cleanCount"
Write-Warn "[!] POTENTIALLY AFFECTED projects: $potentialCount"
Write-Bad "[!!] COMPROMISED projects: $compromisedCount"

if ($errorCount -gt 0) {
  Write-Bad "[ERROR] Scan errors: $errorCount"
}

if ($compromisedCount -gt 0) {
  Write-Bad "FINAL STATUS: COMPROMISED"
  exit 2
}

if ($potentialCount -gt 0) {
  Write-Warn "FINAL STATUS: POTENTIALLY AFFECTED"
  exit 1
}

if ($errorCount -gt 0) {
  Write-Bad "FINAL STATUS: INCOMPLETE (ERRORS)"
  exit 3
}

Write-Ok "FINAL STATUS: CLEAN"
exit 0
