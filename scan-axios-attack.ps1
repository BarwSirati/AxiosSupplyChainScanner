param(
  [string]$TargetPath = "."
)

$ErrorActionPreference = "SilentlyContinue"

$resolved = Resolve-Path -Path $TargetPath
if (-not $resolved) {
  Write-Host "[ERROR] Target directory not found: $TargetPath"
  exit 3
}

$TargetPath = $resolved.Path
$hasPotential = $false
$hasCompromised = $false
$notes = New-Object System.Collections.Generic.List[string]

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

function Add-Potential {
  param([string]$Message)
  $script:hasPotential = $true
  [void]$script:notes.Add("POTENTIALLY AFFECTED: $Message")
}

function Add-Compromised {
  param([string]$Message)
  $script:hasCompromised = $true
  [void]$script:notes.Add("COMPROMISED: $Message")
}

Write-Info "[*] Axios Supply-Chain Scanner"
Write-Info "[*] Target: $TargetPath"

# 1) Check dependency tree (if npm is available and this looks like a Node project).
$npm = Get-Command npm -ErrorAction SilentlyContinue
if ($npm -and (Test-Path (Join-Path $TargetPath "package.json"))) {
  $npmOutput = & npm list axios --all 2>$null
  if ($npmOutput -match 'axios@(1\.14\.1|0\.30\.4)\b') {
    Add-Potential "npm dependency tree contains axios@1.14.1 or axios@0.30.4"
  }
}
else {
  Write-Warn "[-] npm tree check skipped (npm missing or package.json not found in target root)"
}

# 1) Check lockfiles for vulnerable versions.
$lockfileNames = @("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
$lockfiles = Get-ChildItem -Path $TargetPath -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $lockfileNames -contains $_.Name }

foreach ($lockfile in $lockfiles) {
  if ($lockfile.Extension -eq ".json") {
    $nearAxios = Select-String -Path $lockfile.FullName -Pattern '"axios"|node_modules/axios' -Context 0,2 -ErrorAction SilentlyContinue
    $matched = $false
    foreach ($entry in $nearAxios) {
      $contextText = $entry.Line + "`n" + ($entry.Context.PostContext -join "`n")
      if ($contextText -match '1\.14\.1|0\.30\.4') {
        $matched = $true
        break
      }
    }

    if ($matched) {
      Add-Potential "suspicious axios version found in lockfile: $($lockfile.FullName)"
    }
  }
  else {
    $content = Get-Content -Path $lockfile.FullName -Raw -ErrorAction SilentlyContinue
    if ($content -match 'axios.*(1\.14\.1|0\.30\.4)|(1\.14\.1|0\.30\.4).*axios') {
      Add-Potential "suspicious axios version found in lockfile: $($lockfile.FullName)"
    }
  }
}

# 2) Check for hidden dropper package directory.
$dropperDirs = Get-ChildItem -Path $TargetPath -Recurse -Directory -Filter "plain-crypto-js" -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -match '[\\/]node_modules[\\/]plain-crypto-js$' }

foreach ($dir in $dropperDirs) {
  Add-Potential "dropper directory present: $($dir.FullName)"
}

# 3) Check for OS-specific RAT artifacts.
$runningOnWindows = $false
$runningOnLinux = $false
$runningOnMacOS = $false

if ($PSVersionTable.PSEdition -eq "Desktop") {
  # Windows PowerShell only runs on Windows.
  $runningOnWindows = $true
}
else {
  $runningOnWindows = [bool]$IsWindows
  $runningOnLinux = [bool]$IsLinux
  $runningOnMacOS = [bool]$IsMacOS
}

if ($runningOnMacOS -and (Test-Path "/Library/Caches/com.apple.act.mond")) {
  Add-Compromised "RAT artifact exists: /Library/Caches/com.apple.act.mond"
}

if ($runningOnLinux -and (Test-Path "/tmp/ld.py")) {
  Add-Compromised "RAT artifact exists: /tmp/ld.py"
}

if ($runningOnWindows) {
  $programData = $env:ProgramData
  if (-not $programData) {
    $programData = "C:\ProgramData"
  }

  $wtPath = Join-Path $programData "wt.exe"
  if (Test-Path $wtPath) {
    Add-Compromised "RAT artifact exists: $wtPath"
  }
}

if ($notes.Count -eq 0) {
  Write-Ok "[OK] No indicators found."
}

foreach ($note in $notes) {
  if ($note.StartsWith("COMPROMISED:")) {
    Write-Bad "[!!] $note"
  }
  else {
    Write-Warn "[!] $note"
  }
}

if ($hasCompromised) {
  Write-Bad "FINAL STATUS: COMPROMISED"
  exit 2
}

if ($hasPotential) {
  Write-Warn "FINAL STATUS: POTENTIALLY AFFECTED"
  exit 1
}

Write-Ok "FINAL STATUS: CLEAN"
exit 0
