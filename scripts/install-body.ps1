# Native Windows installer body for LASA.
# Prefixed at publish time with: $SiteUrl, $LasaRepo (see publish-distribution.sh).
#
# No param() block: the standard install path is `irm <url>/install.ps1 | iex`,
# which evaluates downloaded text as a scriptblock and cannot bind -Switch
# arguments the way running a saved .ps1 file can. Options are read from
# environment variables instead, so both invocation styles work identically.
#
# Security tier, stated honestly rather than implied: this installer verifies
# the downloaded archive's SHA-256 digest against the release manifest, and
# fetches that manifest only over TLS 1.2+. It does NOT verify the manifest's
# OpenPGP signature the way install.sh does on Linux/macOS -- Windows has no
# gpg available by default, and shipping one solely for this would need its
# own packaging decision. If gpg.exe is found on PATH, it is used to verify
# the signature as a bonus; otherwise this prints exactly what was and was
# not verified, rather than silently claiming the stronger guarantee.

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Check = [bool]$env:LASA_CHECK
$DryRun = [bool]$env:LASA_DRY_RUN
$Version = $env:LASA_VERSION
$InstallDir = $env:LASA_INSTALL_DIR

if (-not $SiteUrl) { $SiteUrl = "https://lasa.secureobs.com" }
$SiteUrl = $SiteUrl.TrimEnd("/")
if (-not $LasaRepo) { $LasaRepo = "jasonachkar/lasa" }

function Write-Step([string]$Message) { Write-Host $Message }
function Fail([string]$Message) { Write-Error "Error: $Message"; exit 1 }

if ($Version -and $Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
    Fail "Invalid -Version '$Version' (expected MAJOR.MINOR.PATCH)"
}

# 1. Verify OS and architecture. Only amd64 is built today; see
# docs/maintainer/windows-completion-ledger.md for exactly what the Windows
# engine collects once installed -- narrower than Linux/macOS as of this writing.
if (-not $IsWindows -and $PSVersionTable.PSVersion.Major -ge 6) {
    Fail "This installer targets native Windows. On Linux or macOS, use install.sh instead."
}
$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne "AMD64") {
    Fail "Unsupported architecture: $arch (LASA ships windows/amd64 only)"
}

Write-Host ""
Write-Host "LASA Installer" -ForegroundColor Cyan
Write-Host ""
Write-Host "Platform:     Windows/amd64"
Write-Host "PowerShell:   $($PSVersionTable.PSVersion)"

$existing = Get-Command lasa -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Installed:    $($existing.Source)"
}

$gpgAvailable = [bool](Get-Command gpg -ErrorAction SilentlyContinue)
if ($gpgAvailable) {
    Write-Host "Verification: SHA-256 digest + OpenPGP manifest signature (gpg.exe found)"
} else {
    Write-Host "Verification: SHA-256 digest only (gpg.exe not found; manifest signature not checked)" -ForegroundColor Yellow
}
Write-Host ""

if ($Check) {
    Write-Host "Check completed. Standalone install is available for windows/amd64."
    exit 0
}

$destDir = if ($InstallDir) { $InstallDir } else { Join-Path $env:LOCALAPPDATA "Programs\lasa" }
$destBin = Join-Path $destDir "lasa.exe"

if ($DryRun) {
    Write-Host "Dry-run mode (no files will be modified):"
    Write-Host "  1. Download and verify signed manifest $SiteUrl/releases/stable.json (.asc)"
    Write-Host "  2. Verify archive SHA-256 digest and extract lasa.exe"
    Write-Host "  3. Install to $destBin"
    Write-Host "  4. Add $destDir to the current user's PATH if missing"
    exit 0
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    Write-Step "Fetching release manifest..."
    $manifestPath = Join-Path $temp "stable.json"
    Invoke-WebRequest -Uri "$SiteUrl/releases/stable.json" -OutFile $manifestPath -UseBasicParsing

    if ($gpgAvailable) {
        Write-Step "Verifying manifest signature..."
        $ascPath = Join-Path $temp "stable.json.asc"
        Invoke-WebRequest -Uri "$SiteUrl/releases/stable.json.asc" -OutFile $ascPath -UseBasicParsing
        $gpgOut = & gpg --batch --status-fd 1 --verify $ascPath $manifestPath 2>&1
        if (-not ($gpgOut -join "`n" | Select-String "VALIDSIG")) {
            Fail "Release manifest signature verification failed; refusing to download binary."
        }
    }

    $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.schema -ne "lasa.release/v1" -or $manifest.channel -ne "stable") {
        Fail "Invalid release manifest"
    }
    if ($Version -and $manifest.version -ne $Version) {
        Fail "Requested version $Version does not match stable release $($manifest.version)"
    }

    $artifact = $manifest.artifacts | Where-Object { $_.os -eq "windows" -and $_.arch -eq "amd64" -and $_.format -eq "zip" } | Select-Object -First 1
    if (-not $artifact) {
        Fail "No windows/amd64 zip artifact found in the release manifest"
    }

    Write-Step "Downloading LASA $($manifest.version) (windows/amd64)..."
    $zipPath = Join-Path $temp "lasa.zip"
    Invoke-WebRequest -Uri $artifact.url -OutFile $zipPath -UseBasicParsing

    $gotSha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($gotSha -ne $artifact.sha256) {
        Fail "Archive SHA-256 mismatch (expected $($artifact.sha256), got $gotSha)"
    }

    Write-Step "Extracting..."
    $extractDir = Join-Path $temp "extract"
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $exe = Join-Path $extractDir "lasa.exe"
    if (-not (Test-Path $exe)) {
        Fail "Extracted archive did not contain lasa.exe"
    }
    $gotVersion = & $exe version
    if ($gotVersion -ne $manifest.version) {
        Fail "Extracted binary version mismatch (expected $($manifest.version), got $gotVersion)"
    }

    Write-Step "Installing to $destBin..."
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    Copy-Item -Path $exe -Destination $destBin -Force

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (($userPath -split ";") -notcontains $destDir) {
        [Environment]::SetEnvironmentVariable("Path", "$userPath;$destDir", "User")
        Write-Host "Added $destDir to your user PATH. Restart your terminal to pick it up."
    }

    $verified = & $destBin version
    Write-Host ""
    Write-Host "LASA $verified installed successfully ($destBin)." -ForegroundColor Green
    Write-Host ""
    Write-Host "Get started:"
    Write-Host "  lasa doctor"
    Write-Host "  lasa scan"
} finally {
    Remove-Item -Path $temp -Recurse -Force -ErrorAction SilentlyContinue
}
