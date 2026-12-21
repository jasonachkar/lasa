#!/usr/bin/env bash
# Optional Authenticode (Windows) and Apple Developer ID + Notarization (macOS)
# signing helper for LASA cross-platform release artifacts.
#
# Usage:
#   scripts/release/sign-cross-platform.sh --version X.Y.Z [--macos] [--windows] [--all] [--dry-run]
#
# Environment variables (never pass secrets on the command line):
#   macOS signing & notarization:
#     APPLE_DEVELOPER_ID_APP   "Developer ID Application: Name (TEAMID)"
#     APPLE_NOTARY_PROFILE     Keychain profile created via `xcrun notarytool store-credentials`
#       (or APPLE_ID + APPLE_TEAM_ID + APPLE_APP_PASSWORD)
#
#   Windows Authenticode signing (choose ONE method):
#     1) Azure Trusted Signing (Windows):
#        AZURE_SIGNING_DLIB           Path to Azure.CodeSigning.Dlib.dll
#        AZURE_SIGNING_METADATA_JSON  Path to metadata.json (Endpoint/Account/CertProfile)
#     2) PFX certificate (Windows signtool.exe OR macOS/Linux osslsigncode):
#        WINDOWS_CERT_PFX             Path to .pfx/.p12 code-signing certificate
#        WINDOWS_CERT_PASSWORD        Certificate password
#
#   Optional timestamp URL:
#     WINDOWS_TIMESTAMP_URL        Default: http://timestamp.digicert.com
set -euo pipefail
umask 022

cd "$(dirname "$0")/../.."

usage() {
  cat <<'EOF'
Usage: scripts/release/sign-cross-platform.sh --version X.Y.Z [options]

Options:
  --version X.Y.Z   Target release version (required, MAJOR.MINOR.PATCH)
  --macos           Sign and notarize dist/lasa-X.Y.Z-darwin-arm64 (+ repackage tarball)
  --windows         Authenticode-sign dist/lasa-X.Y.Z-windows-amd64.exe (+ repackage zip)
  --all             Sign both macOS and Windows artifacts
  --dry-run         Validate tools, inputs, and environment without signing
  --help            Show this help message
EOF
}

version=""
do_macos=false
do_windows=false
dry_run=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version=${2:-}; shift 2 ;;
    --macos) do_macos=true; shift ;;
    --windows) do_windows=true; shift ;;
    --all) do_macos=true; do_windows=true; shift ;;
    --dry-run) dry_run=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Error: --version must be MAJOR.MINOR.PATCH" >&2; exit 2; }
if ! $do_macos && ! $do_windows; then
  echo "Error: specify --macos, --windows, or --all" >&2
  exit 2
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sign_macos() {
  local bin="dist/lasa-$version-darwin-arm64"
  local tar_path="dist/lasa-$version-darwin-arm64.tar.gz"
  local identity="${APPLE_DEVELOPER_ID_APP:-}"

  echo "[macos] Checking prerequisites for $bin"
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Error: macOS codesign/notarytool requires a macOS host" >&2
    exit 1
  fi
  for tool in codesign xcrun; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Error: missing required macOS tool: $tool" >&2; exit 1; }
  done
  [[ -n $identity ]] || { echo "Error: set APPLE_DEVELOPER_ID_APP (e.g. 'Developer ID Application: Name (TEAMID)')" >&2; exit 1; }
  if [[ -z "${APPLE_NOTARY_PROFILE:-}" ]] && [[ -z "${APPLE_ID:-}" || -z "${APPLE_TEAM_ID:-}" || -z "${APPLE_APP_PASSWORD:-}" ]]; then
    echo "Error: set APPLE_NOTARY_PROFILE or APPLE_ID + APPLE_TEAM_ID + APPLE_APP_PASSWORD" >&2
    exit 1
  fi
  test -f "$bin" || { echo "Error: missing $bin (run make cross-platform-binaries VERSION=$version first)" >&2; exit 1; }

  if $dry_run; then
    echo "[dry-run] Would codesign $bin with hardened runtime + timestamp"
    echo "[dry-run] Would repackage $tar_path and submit to Apple Notary Service"
    return 0
  fi

  echo "[macos] Signing $bin with hardened runtime..."
  codesign --force --options runtime --timestamp --sign "$identity" "$bin"
  codesign --verify --deep --strict --verbose=2 "$bin"

  echo "[macos] Rebuilding $tar_path with signed binary..."
  bash scripts/package-cross-platform.sh "$version"

  local notary_zip
  notary_zip="$(mktemp -t lasa-notary).zip"
  trap 'rm -f "$notary_zip"' RETURN
  ditto -c -k --keepParent "$bin" "$notary_zip"

  echo "[macos] Submitting to Apple Notary Service (waiting for completion)..."
  if [[ -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
    xcrun notarytool submit "$notary_zip" --keychain-profile "$APPLE_NOTARY_PROFILE" --wait
  else
    xcrun notarytool submit "$notary_zip" \
      --apple-id "$APPLE_ID" \
      --team-id "$APPLE_TEAM_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --wait
  fi

  echo "[macos] Signed & notarized $tar_path (sha256=$(sha256_file "$tar_path"))"
}

sign_windows() {
  local bin="dist/lasa-$version-windows-amd64.exe"
  local zip_path="dist/lasa-$version-windows-amd64.zip"
  local ts_url="${WINDOWS_TIMESTAMP_URL:-http://timestamp.digicert.com}"

  echo "[windows] Checking prerequisites for $bin"
  test -f "$bin" || { echo "Error: missing $bin (run make cross-platform-binaries VERSION=$version first)" >&2; exit 1; }

  local mode=""
  if [[ -n "${AZURE_SIGNING_DLIB:-}" && -n "${AZURE_SIGNING_METADATA_JSON:-}" ]]; then
    command -v signtool.exe >/dev/null 2>&1 || command -v signtool >/dev/null 2>&1 || {
      echo "Error: Azure Trusted Signing requires Windows signtool.exe" >&2; exit 1
    }
    mode="azure"
  elif [[ -n "${WINDOWS_CERT_PFX:-}" ]]; then
    test -f "$WINDOWS_CERT_PFX" || { echo "Error: WINDOWS_CERT_PFX not found: $WINDOWS_CERT_PFX" >&2; exit 1; }
    [[ -n "${WINDOWS_CERT_PASSWORD:-}" ]] || { echo "Error: WINDOWS_CERT_PASSWORD must be set with WINDOWS_CERT_PFX" >&2; exit 1; }
    if command -v signtool.exe >/dev/null 2>&1 || command -v signtool >/dev/null 2>&1; then
      mode="signtool-pfx"
    elif command -v osslsigncode >/dev/null 2>&1; then
      mode="osslsigncode"
    else
      echo "Error: install osslsigncode (macOS: brew install osslsigncode, Linux: apt install osslsigncode) or run on Windows with signtool.exe" >&2
      exit 1
    fi
  else
    echo "Error: configure either AZURE_SIGNING_DLIB+AZURE_SIGNING_METADATA_JSON or WINDOWS_CERT_PFX+WINDOWS_CERT_PASSWORD" >&2
    exit 1
  fi

  if $dry_run; then
    echo "[dry-run] Would Authenticode-sign $bin using mode=$mode (timestamp=$ts_url)"
    echo "[dry-run] Would repackage $zip_path and refresh dist/CROSS_PLATFORM_SHA256SUMS"
    return 0
  fi

  local signtool_bin="signtool"
  command -v signtool.exe >/dev/null 2>&1 && signtool_bin="signtool.exe"

  case "$mode" in
    azure)
      "$signtool_bin" sign /v /debug /fd SHA256 /tr "http://timestamp.acs.microsoft.com" /td SHA256 \
        /dlib "$AZURE_SIGNING_DLIB" /dmdf "$AZURE_SIGNING_METADATA_JSON" "$bin"
      "$signtool_bin" verify /pa /v "$bin"
      ;;
    signtool-pfx)
      "$signtool_bin" sign /v /fd SHA256 /tr "$ts_url" /td SHA256 \
        /f "$WINDOWS_CERT_PFX" /p "$WINDOWS_CERT_PASSWORD" "$bin"
      "$signtool_bin" verify /pa /v "$bin"
      ;;
    osslsigncode)
      local tmp_signed="${bin}.signed"
      osslsigncode sign \
        -pkcs12 "$WINDOWS_CERT_PFX" \
        -pass "$WINDOWS_CERT_PASSWORD" \
        -n "LASA - Local Attack Surface Analyzer" \
        -i "https://lasa.secureobs.com" \
        -h sha256 \
        -ts "$ts_url" \
        -in "$bin" -out "$tmp_signed"
      osslsigncode verify -in "$tmp_signed"
      mv "$tmp_signed" "$bin"
      ;;
  esac

  echo "[windows] Rebuilding $zip_path with Authenticode-signed binary..."
  bash scripts/package-cross-platform.sh "$version"
  echo "[windows] Signed $zip_path (sha256=$(sha256_file "$zip_path"))"
}

if $do_macos; then
  sign_macos
fi
if $do_windows; then
  sign_windows
fi
