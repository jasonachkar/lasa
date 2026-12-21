#!/usr/bin/env bash
# One-time setup helper to enable automated CI submissions from LASA GitHub
# Releases to microsoft/winget-pkgs and Homebrew/homebrew-core via
# .github/workflows/publish-channels.yml.
#
# Usage:
#   scripts/release/bootstrap-channels.sh --status
#   WINGET_GITHUB_TOKEN=... scripts/release/bootstrap-channels.sh --enable-winget
#   HOMEBREW_CORE_GITHUB_TOKEN=... scripts/release/bootstrap-channels.sh --enable-homebrew-core
#   scripts/release/bootstrap-channels.sh --pause
set -euo pipefail

REPO="${LASA_REPO:-jasonachkar/lasa}"

usage() {
  cat <<'EOF'
Usage: scripts/release/bootstrap-channels.sh [options]

Options:
  --status                Show current channel auto-submission variables and fork status
  --enable-winget         Fork microsoft/winget-pkgs, set WINGET_GITHUB_TOKEN (from env), and set ENABLE_WINGET_AUTO_SUBMIT=true
  --enable-homebrew-core  Fork Homebrew/homebrew-core, set HOMEBREW_CORE_GITHUB_TOKEN (from env), and set ENABLE_HOMEBREW_CORE_AUTO_SUBMIT=true
  --pause                 Set both ENABLE_*_AUTO_SUBMIT variables to false
  --help                  Show this help message
EOF
}

command -v gh >/dev/null 2>&1 || { echo "Error: GitHub CLI (gh) is required" >&2; exit 1; }

if [[ $# -eq 0 ]]; then
  usage
  exit 2
fi

show_status() {
  local user
  user="$(gh api user --jq '.login')"
  echo "Repository: $REPO (GitHub user: $user)"
  for var in ENABLE_WINGET_AUTO_SUBMIT ENABLE_HOMEBREW_CORE_AUTO_SUBMIT; do
    val="$(gh variable get "$var" --repo "$REPO" 2>/dev/null || echo "<unset>")"
    printf "  %-34s %s\n" "$var:" "$val"
  done
  for fork in winget-pkgs homebrew-core; do
    if gh repo view "${user}/${fork}" >/dev/null 2>&1; then
      printf "  %-34s %s\n" "Fork ${user}/${fork}:" "present"
    else
      printf "  %-34s %s\n" "Fork ${user}/${fork}:" "not created yet"
    fi
  done
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --status) show_status; shift ;;
    --enable-winget)
      [[ -n "${WINGET_GITHUB_TOKEN:-}" ]] || { echo "Error: export WINGET_GITHUB_TOKEN (PAT with public_repo scope) before running --enable-winget" >&2; exit 1; }
      gh repo fork microsoft/winget-pkgs --clone=false >/dev/null 2>&1 || true
      printf '%s' "$WINGET_GITHUB_TOKEN" | gh secret set WINGET_GITHUB_TOKEN --repo "$REPO"
      gh variable set ENABLE_WINGET_AUTO_SUBMIT --body "true" --repo "$REPO"
      echo "Enabled automated WinGet CI submissions on $REPO."
      shift ;;
    --enable-homebrew-core)
      [[ -n "${HOMEBREW_CORE_GITHUB_TOKEN:-}" ]] || { echo "Error: export HOMEBREW_CORE_GITHUB_TOKEN (PAT with public_repo scope) before running --enable-homebrew-core" >&2; exit 1; }
      gh repo fork Homebrew/homebrew-core --clone=false >/dev/null 2>&1 || true
      printf '%s' "$HOMEBREW_CORE_GITHUB_TOKEN" | gh secret set HOMEBREW_CORE_GITHUB_TOKEN --repo "$REPO"
      gh variable set ENABLE_HOMEBREW_CORE_AUTO_SUBMIT --body "true" --repo "$REPO"
      echo "Enabled automated Homebrew Core CI submissions on $REPO."
      shift ;;
    --pause)
      gh variable set ENABLE_WINGET_AUTO_SUBMIT --body "false" --repo "$REPO"
      gh variable set ENABLE_HOMEBREW_CORE_AUTO_SUBMIT --body "false" --repo "$REPO"
      echo "Paused automated WinGet and Homebrew Core CI submissions on $REPO."
      shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
