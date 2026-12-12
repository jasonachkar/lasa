<#
.SYNOPSIS
    Non-destructive Windows acceptance test harness for LASA WSL security controls.

.DESCRIPTION
    Creates an isolated, disposable WSL distribution from an exported rootfs tarball
    (or specified source distribution snapshot without modifying the source), installs
    a candidate Linux LASA binary inside the disposable distribution, and validates:
      1. Fresh unhardened WSL2 defaults (auto-detected wsl baseline -> FAIL)
      2. Pending-restart drift detection when /etc/wsl.conf is edited before restart (LASA-WSL-006 -> FAIL)
      3. Hardened WSL2 after per-distro `wsl --terminate <disposable>` (LASA-WSL-001/002/003/006 -> PASS)
      4. Automount disabled vs manual DrvFs mount without metadata (LASA-WSL-003 -> FAIL)
      5. Standard vs elevated `--profile deep` and `--enforce-baseline` exit codes

    SAFETY GUARANTEES:
      - NEVER modifies any existing user WSL distribution.
      - NEVER calls global `wsl --shutdown`.
      - ONLY terminates and unregisters the dedicated disposable test distribution.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File test\wsl\wsl-acceptance.ps1 -LasaBinary .\lasa_linux_amd64 -RootfsTar .\ubuntu-24.04-rootfs.tar
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LasaBinary,

    [Parameter(Mandatory = $true)]
    [string]$RootfsTar,

    [string]$DistroName = "lasa-acceptance-disposable",

    [int]$WSLVersion = 2
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $LasaBinary)) {
    throw "LASA Linux binary not found: $LasaBinary"
}
if (-not (Test-Path -LiteralPath $RootfsTar)) {
    throw "Rootfs tarball not found: $RootfsTar"
}

$existing = (wsl.exe -l -q 2>$null | ForEach-Object { ($_ -replace "`0", "").Trim() }) | Where-Object { $_ -eq $DistroName }
if ($existing) {
    throw "Refusing to overwrite existing WSL distribution '$DistroName'. Choose a unique -DistroName or unregister it manually first."
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lasa-wsl-accept-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null

function Invoke-InDisposableWSL {
    param([string]$Script)
    wsl.exe -d $DistroName -u root -- bash -euo pipefail -c $Script
    if ($LASTEXITCODE -ne 0) {
        throw "WSL command failed with exit code $LASTEXITCODE"
    }
}

try {
    Write-Host "[1/6] Importing disposable WSL$WSLVersion distribution '$DistroName' into $workDir..."
    wsl.exe --import $DistroName $workDir $RootfsTar --version $WSLVersion
    if ($LASTEXITCODE -ne 0) { throw "wsl --import failed ($LASTEXITCODE)" }

    $absBin = (Resolve-Path -LiteralPath $LasaBinary).Path
    $absVerify = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "verify-in-wsl.sh")).Path
    $wslBinPath = (wsl.exe -d $DistroName -u root -- wslpath -u $absBin).Trim()
    $wslVerifyPath = (wsl.exe -d $DistroName -u root -- wslpath -u $absVerify).Trim()

    Invoke-InDisposableWSL "install -m 0755 '$wslBinPath' /usr/local/bin/lasa && install -m 0755 '$wslVerifyPath' /usr/local/bin/verify-in-wsl.sh"

    Write-Host "[2/6] Verifying fresh unhardened WSL$WSLVersion defaults..."
    Invoke-InDisposableWSL "/usr/local/bin/verify-in-wsl.sh fresh $WSLVersion"

    Write-Host "[3/6] Writing hardened /etc/wsl.conf WITHOUT restarting (expecting pending-restart drift LASA-WSL-006 FAIL)..."
    $wslConf = @"
[interop]
enabled=false
appendWindowsPath=false

[automount]
enabled=true
options="metadata,umask=22,fmask=11"

[boot]
systemd=true
"@
    Invoke-InDisposableWSL "cat > /etc/wsl.conf <<'EOF'`n$wslConf`nEOF"
    Invoke-InDisposableWSL "/usr/local/bin/verify-in-wsl.sh drift $WSLVersion"

    Write-Host "[4/6] Restarting ONLY disposable distro '$DistroName' via wsl --terminate (never global --shutdown)..."
    wsl.exe --terminate $DistroName
    Start-Sleep -Seconds 2

    Write-Host "[5/6] Verifying hardened WSL$WSLVersion state after distro restart..."
    Invoke-InDisposableWSL "/usr/local/bin/verify-in-wsl.sh hardened $WSLVersion"

    Write-Host "[6/6] Verifying automount=false with clean restart..."
    $noAutoConf = @"
[interop]
enabled=false
appendWindowsPath=false

[automount]
enabled=false

[boot]
systemd=true
"@
    Invoke-InDisposableWSL "cat > /etc/wsl.conf <<'EOF'`n$noAutoConf`nEOF"
    wsl.exe --terminate $DistroName
    Start-Sleep -Seconds 2
    Invoke-InDisposableWSL "/usr/local/bin/verify-in-wsl.sh no-automount $WSLVersion"

    Write-Host "ALL WSL ACCEPTANCE CHECKS PASSED!" -ForegroundColor Green
}
finally {
    Write-Host "Cleaning up disposable WSL distribution '$DistroName'..."
    wsl.exe --terminate $DistroName 2>$null | Out-Null
    wsl.exe --unregister $DistroName 2>$null | Out-Null
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
