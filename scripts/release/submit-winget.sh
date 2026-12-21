#!/usr/bin/env bash
# Generate, validate, and submit a WinGet (microsoft/winget-pkgs) pull request
# for a published LASA GitHub Release.
#
# Usage:
#   scripts/release/submit-winget.sh [--version X.Y.Z] [--dry-run] [--new-package] [--out-dir DIR]
#
# Works on macOS, Linux, and Windows (Git Bash / WSL):
#   - Verifies the published lasa-X.Y.Z-windows-amd64.zip SHA-256 directly
#     against the GitHub Release asset download (and SHA256SUMS when present).
#   - Generates WinGet 1.6.0 manifests under manifests/j/jasonachkar/LASA/X.Y.Z/.
#   - Runs `winget validate` automatically when executed on Windows with winget.
#   - Unless --dry-run is set, forks/syncs microsoft/winget-pkgs via `gh`,
#     commits the manifests on a clean branch, and opens the official PR.
set -euo pipefail
umask 022

cd "$(dirname "$0")/../.."

REPO="${LASA_REPO:-jasonachkar/lasa}"
WINGET_UPSTREAM="${WINGET_UPSTREAM:-microsoft/winget-pkgs}"
PACKAGE_ID="jasonachkar.LASA"

usage() {
  cat <<'EOF'
Usage: scripts/release/submit-winget.sh [options]

Options:
  --version X.Y.Z   Published LASA version (default: latest GitHub Release)
  --sha256 HEX      Optional pre-verified SHA-256 (skips asset download in --dry-run)
  --new-package     Use "New package:" PR title (first-ever WinGet submission)
  --out-dir DIR     Write generated manifests to DIR instead of a temporary directory
  --dry-run         Generate and validate manifests locally without opening a PR
  --help            Show this help message
EOF
}

version=""
override_sha256=""
new_package=false
out_dir=""
dry_run=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version=${2:-}; shift 2 ;;
    --sha256) override_sha256=${2:-}; shift 2 ;;
    --new-package) new_package=true; shift ;;
    --out-dir) out_dir=${2:-}; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for tool in curl git; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Error: missing required tool: $tool" >&2; exit 1; }
done
if ! $dry_run || [[ -z $version ]]; then
  command -v gh >/dev/null 2>&1 || { echo "Error: GitHub CLI (gh) is required" >&2; exit 1; }
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

if [[ -z $version ]]; then
  tag="$(gh release view --repo "$REPO" --json tagName --jq '.tagName')"
  version="${tag#v}"
fi
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Error: expected MAJOR.MINOR.PATCH version, got '$version'" >&2; exit 2; }

zip_name="lasa-${version}-windows-amd64.zip"
zip_url="https://github.com/${REPO}/releases/download/v${version}/${zip_name}"
release_notes_url="https://github.com/${REPO}/releases/tag/v${version}"
release_date="$(date -u +%Y-%m-%d)"

tmp_work="$(mktemp -d)"
trap 'rm -rf "$tmp_work"' EXIT

sha256_upper=""
if [[ -n $override_sha256 ]]; then
  [[ $override_sha256 =~ ^[0-9a-fA-F]{64}$ ]] || { echo "Error: --sha256 must be 64 hex characters" >&2; exit 2; }
  sha256_upper="$(printf '%s' "$override_sha256" | tr '[:lower:]' '[:upper:]')"
else
  echo "[winget] Downloading $zip_url to compute verified SHA-256..."
  curl --proto '=https' --tlsv1.2 -fsSLo "$tmp_work/$zip_name" "$zip_url"
  computed="$(sha256_file "$tmp_work/$zip_name")"

  # Cross-check against published CROSS_PLATFORM_SHA256SUMS or SHA256SUMS if present on the release.
  for sum_file in CROSS_PLATFORM_SHA256SUMS SHA256SUMS; do
    sum_url="https://github.com/${REPO}/releases/download/v${version}/${sum_file}"
    if curl --proto '=https' --tlsv1.2 -fsSLo "$tmp_work/$sum_file" "$sum_url" 2>/dev/null; then
      expected="$(awk -v f="$zip_name" '$2 == f || $2 == "*"f {print $1}' "$tmp_work/$sum_file" | head -n1)"
      if [[ -n $expected && "$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "$computed" | tr '[:upper:]' '[:lower:]')" ]]; then
        echo "Error: SHA-256 mismatch for $zip_name (computed=$computed, $sum_file=$expected)" >&2
        exit 1
      fi
    fi
  done

  # Verify zip contains lasa.exe and check Authenticode status if osslsigncode is available.
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "$tmp_work/$zip_name" lasa.exe -d "$tmp_work/extracted" || {
      echo "Error: $zip_name does not contain lasa.exe at archive root" >&2
      exit 1
    }
    if command -v osslsigncode >/dev/null 2>&1; then
      if osslsigncode verify -in "$tmp_work/extracted/lasa.exe" >/dev/null 2>&1; then
        echo "[winget] Verified Authenticode signature on lasa.exe"
      else
        echo "[winget] Notice: lasa.exe is not Authenticode-signed (WinGet accepts unsigned GitHub Release zips, though signing improves SmartScreen reputation)"
      fi
    fi
  fi

  sha256_upper="$(printf '%s' "$computed" | tr '[:lower:]' '[:upper:]')"
fi

manifest_root="${out_dir:-$tmp_work/manifests}"
manifest_dir="${manifest_root}/j/jasonachkar/LASA/${version}"
mkdir -p "$manifest_dir"

cat > "${manifest_dir}/${PACKAGE_ID}.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json

PackageIdentifier: ${PACKAGE_ID}
PackageVersion: ${version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
EOF

cat > "${manifest_dir}/${PACKAGE_ID}.installer.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json

PackageIdentifier: ${PACKAGE_ID}
PackageVersion: ${version}
InstallerLocale: en-US
Platform:
- Windows.Desktop
MinimumOSVersion: 10.0.0.0
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: lasa.exe
  PortableCommandAlias: lasa
UpgradeBehavior: uninstallPrevious
ReleaseDate: ${release_date}
Installers:
- Architecture: x64
  InstallerUrl: ${zip_url}
  InstallerSha256: ${sha256_upper}
ManifestType: installer
ManifestVersion: 1.6.0
EOF

cat > "${manifest_dir}/${PACKAGE_ID}.locale.en-US.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json

PackageIdentifier: ${PACKAGE_ID}
PackageVersion: ${version}
PackageLocale: en-US
Publisher: Jason Achkar Diab
PublisherUrl: https://github.com/jasonachkar
PublisherSupportUrl: https://github.com/${REPO}/issues
PackageName: LASA
PackageUrl: https://lasa.secureobs.com
License: MIT
LicenseUrl: https://github.com/${REPO}/blob/main/LICENSE
ShortDescription: Scoped read-only local attack surface analyzer
Description: >-
  LASA inspects a host's local attack surface across accounts, services,
  persistence mechanisms, network exposure, permissions, and OS security
  posture, reporting evidence-backed conditional risks. It is strictly
  read-only and offline-first.
Tags:
- security
- security-tools
- attack-surface
- hardening
- vulnerability-scanner
ReleaseNotesUrl: ${release_notes_url}
ManifestType: defaultLocale
ManifestVersion: 1.6.0
EOF

echo "[winget] Generated WinGet 1.6.0 manifests in ${manifest_dir}"

if command -v winget.exe >/dev/null 2>&1; then
  echo "[winget] Running winget.exe validate..."
  winget.exe validate --manifest "$manifest_dir"
elif command -v winget >/dev/null 2>&1; then
  echo "[winget] Running winget validate..."
  winget validate --manifest "$manifest_dir"
else
  echo "[winget] Note: winget CLI not installed on this host (WinGetbot will validate on the PR)"
fi

if $dry_run; then
  echo "[dry-run] Manifests generated cleanly; skipping fork/push/PR creation."
  ls -la "$manifest_dir"
  exit 0
fi

gh_user="$(gh api user --jq '.login')"
echo "[winget] Ensuring fork ${gh_user}/winget-pkgs exists and is up to date..."
if ! gh repo view "${gh_user}/winget-pkgs" >/dev/null 2>&1; then
  gh repo fork "$WINGET_UPSTREAM" --clone=false
fi
gh repo sync "${gh_user}/winget-pkgs" --source "$WINGET_UPSTREAM" || true

clone_dir="$tmp_work/winget-pkgs"
git clone --depth=1 "https://github.com/${gh_user}/winget-pkgs.git" "$clone_dir"
branch="jasonachkar-lasa-${version}"
git -C "$clone_dir" checkout -b "$branch"

target_rel="manifests/j/jasonachkar/LASA/${version}"
mkdir -p "${clone_dir}/${target_rel}"
cp "${manifest_dir}/${PACKAGE_ID}.yaml" \
   "${manifest_dir}/${PACKAGE_ID}.installer.yaml" \
   "${manifest_dir}/${PACKAGE_ID}.locale.en-US.yaml" \
   "${clone_dir}/${target_rel}/"

pr_prefix="New version"
if $new_package; then
  pr_prefix="New package"
fi
pr_title="${pr_prefix}: ${PACKAGE_ID} version ${version}"

git -C "$clone_dir" add "$target_rel"
git -C "$clone_dir" commit -m "$pr_title"
git -C "$clone_dir" push -u origin "$branch"

pr_body="Automated WinGet submission for **LASA v${version}** (https://lasa.secureobs.com).

- Package ID: \`${PACKAGE_ID}\`
- Release: ${release_notes_url}
- Asset: \`${zip_name}\`
- SHA-256: \`${sha256_upper}\`
- License: MIT"

gh pr create \
  --repo "$WINGET_UPSTREAM" \
  --head "${gh_user}:${branch}" \
  --base master \
  --title "$pr_title" \
  --body "$pr_body"
