#!/usr/bin/env bash
# Single-command orchestrator for optional cross-platform code signing +
# submitting official WinGet (microsoft/winget-pkgs) and Homebrew Core
# (Homebrew/homebrew-core) pull requests for a LASA release.
#
# Note: Your personal Homebrew tap (`jasonachkar/homebrew-lasa`), APT, RPM,
# Arch, Alpine, install.sh, install.ps1, and signed releases/stable.json are
# ALREADY published automatically by `.github/workflows/release.yml`.
#
# Usage:
#   scripts/release/submit-channels.sh --version X.Y.Z [options]
set -euo pipefail
umask 022

cd "$(dirname "$0")/../.."

REPO="${LASA_REPO:-jasonachkar/lasa}"

usage() {
  cat <<'EOF'
Usage: scripts/release/submit-channels.sh [options]

Options:
  --version X.Y.Z     Target release version (default: latest published GitHub Release)
  --sign              Run sign-cross-platform.sh (--all) and re-upload signed assets to GitHub Release
  --sign-macos        Run sign-cross-platform.sh --macos only
  --sign-windows      Run sign-cross-platform.sh --windows only
  --winget            Generate, validate, and open PR to microsoft/winget-pkgs
  --homebrew-core     Generate, audit, and open PR to Homebrew/homebrew-core
  --all               Submit both WinGet and Homebrew Core (combine with --sign if signing locally)
  --new-package       Mark submissions as first-time package/formula PRs
  --force-notability  Override Homebrew Core notability pre-flight guard
  --dry-run           Run all generation/validation steps locally without mutating GitHub
  --help              Show this help message

Examples:
  # Dry-run both WinGet and Homebrew Core submissions for v0.4.0
  bash scripts/release/submit-channels.sh --version 0.4.0 --all --dry-run

  # Submit first-time WinGet PR for the latest published release
  bash scripts/release/submit-channels.sh --winget --new-package

  # Sign macOS + Windows locally, upload to GitHub Release, and submit WinGet + Homebrew Core
  bash scripts/release/submit-channels.sh --version 0.5.0 --sign --all --new-package
EOF
}

version=""
do_sign_macos=false
do_sign_windows=false
do_winget=false
do_homebrew=false
new_pkg=false
force_notability=false
dry_run=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version=${2:-}; shift 2 ;;
    --sign) do_sign_macos=true; do_sign_windows=true; shift ;;
    --sign-macos) do_sign_macos=true; shift ;;
    --sign-windows) do_sign_windows=true; shift ;;
    --winget) do_winget=true; shift ;;
    --homebrew-core) do_homebrew=true; shift ;;
    --all) do_winget=true; do_homebrew=true; shift ;;
    --new-package) new_pkg=true; shift ;;
    --force-notability) force_notability=true; shift ;;
    --dry-run) dry_run=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! $do_sign_macos && ! $do_sign_windows && ! $do_winget && ! $do_homebrew; then
  echo "Error: specify at least one action (--sign, --winget, --homebrew-core, or --all)" >&2
  usage >&2
  exit 2
fi

if [[ -z $version ]]; then
  command -v gh >/dev/null 2>&1 || { echo "Error: pass --version X.Y.Z or install gh CLI" >&2; exit 1; }
  tag="$(gh release view --repo "$REPO" --json tagName --jq '.tagName')"
  version="${tag#v}"
fi
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Error: expected MAJOR.MINOR.PATCH version, got '$version'" >&2; exit 2; }

if $do_sign_macos || $do_sign_windows; then
  sign_args=(--version "$version")
  $do_sign_macos && sign_args+=(--macos)
  $do_sign_windows && sign_args+=(--windows)
  $dry_run && sign_args+=(--dry-run)
  bash scripts/release/sign-cross-platform.sh "${sign_args[@]}"

  if ! $dry_run; then
    upload_assets=()
    $do_sign_macos && upload_assets+=("dist/lasa-${version}-darwin-arm64.tar.gz")
    $do_sign_windows && upload_assets+=("dist/lasa-${version}-windows-amd64.zip")
    [[ -f dist/CROSS_PLATFORM_SHA256SUMS ]] && upload_assets+=("dist/CROSS_PLATFORM_SHA256SUMS")
    echo "[channels] Uploading signed cross-platform assets to GitHub Release v${version}..."
    gh release upload "v${version}" --repo "$REPO" --clobber "${upload_assets[@]}"
  fi
fi

if $do_winget; then
  wg_args=(--version "$version")
  $new_pkg && wg_args+=(--new-package)
  $dry_run && wg_args+=(--dry-run)
  bash scripts/release/submit-winget.sh "${wg_args[@]}"
fi

if $do_homebrew; then
  hb_args=(--version "$version")
  $new_pkg && hb_args+=(--new-formula)
  $force_notability && hb_args+=(--force-notability)
  $dry_run && hb_args+=(--dry-run)
  bash scripts/release/submit-homebrew-core.sh "${hb_args[@]}"
fi
