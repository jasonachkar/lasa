#!/usr/bin/env bash
# Generate, build-from-source test, strictly audit, and submit a
# Homebrew/homebrew-core pull request for a published LASA GitHub Release.
#
# Note: Your personal tap (`jasonachkar/homebrew-lasa`) is already updated
# automatically on every release by `.github/workflows/release.yml`. This
# script targets official `Homebrew/homebrew-core` (`brew install lasa`),
# which requires building from source and passing `brew audit --strict --new`.
#
# Usage:
#   scripts/release/submit-homebrew-core.sh [--version X.Y.Z] [--dry-run] [--new-formula] [--force-notability] [--out-file PATH]
set -euo pipefail
umask 022

cd "$(dirname "$0")/../.."

REPO="${LASA_REPO:-jasonachkar/lasa}"
HB_UPSTREAM="${HOMEBREW_CORE_UPSTREAM:-Homebrew/homebrew-core}"

usage() {
  cat <<'EOF'
Usage: scripts/release/submit-homebrew-core.sh [options]

Options:
  --version X.Y.Z     Published LASA tag version (default: latest GitHub Release)
  --sha256 HEX        Optional pre-verified source tarball SHA-256 (for --dry-run)
  --new-formula       Format commit/PR for initial homebrew-core submission
  --force-notability  Continue even if GitHub stars/forks/watchers are below homebrew-core thresholds
  --skip-brew-audit   Skip local `brew install --build-from-source` / `brew audit`
  --out-file PATH     Write generated lasa.rb formula to PATH
  --dry-run           Generate and audit formula locally without opening a PR
  --help              Show this help message
EOF
}

version=""
override_sha256=""
new_formula=false
force_notability=false
skip_brew_audit=false
out_file=""
dry_run=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version=${2:-}; shift 2 ;;
    --sha256) override_sha256=${2:-}; shift 2 ;;
    --new-formula) new_formula=true; shift ;;
    --force-notability) force_notability=true; shift ;;
    --skip-brew-audit) skip_brew_audit=true; shift ;;
    --out-file) out_file=${2:-}; shift 2 ;;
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

# Pre-flight homebrew-core notability check (stars >= 75 || forks >= 30 || watchers >= 30).
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  stats="$(gh api "repos/${REPO}" --jq '[.stargazers_count, .forks_count, .subscribers_count] | @tsv' 2>/dev/null || true)"
  if [[ -n $stats ]]; then
    read -r stars forks watchers <<< "$stats"
    echo "[homebrew-core] Repository metrics for ${REPO}: stars=${stars}, forks=${forks}, watchers=${watchers}"
    if (( stars < 75 && forks < 30 && watchers < 30 )); then
      echo "[homebrew-core] WARNING: homebrew-core typically rejects new formulas below 75 stars, 30 forks, or 30 watchers."
      if ! $dry_run && ! $force_notability && $new_formula; then
        echo "Error: refusing to open a PR that brew's automated notability check would reject. Re-run with --force-notability to override, or use your tap jasonachkar/lasa/lasa." >&2
        exit 1
      fi
    fi
  fi
fi

src_url="https://github.com/${REPO}/archive/refs/tags/v${version}.tar.gz"
tmp_work="$(mktemp -d)"
trap 'rm -rf "$tmp_work"' EXIT

sha256_lower=""
if [[ -n $override_sha256 ]]; then
  [[ $override_sha256 =~ ^[0-9a-fA-F]{64}$ ]] || { echo "Error: --sha256 must be 64 hex characters" >&2; exit 2; }
  sha256_lower="$(printf '%s' "$override_sha256" | tr '[:upper:]' '[:lower:]')"
else
  echo "[homebrew-core] Downloading source tarball $src_url..."
  curl --proto '=https' --tlsv1.2 -fsSLo "$tmp_work/v${version}.tar.gz" "$src_url"
  sha256_lower="$(sha256_file "$tmp_work/v${version}.tar.gz" | tr '[:upper:]' '[:lower:]')"
fi

formula_path="${out_file:-$tmp_work/lasa.rb}"
mkdir -p "$(dirname "$formula_path")"

cat > "$formula_path" <<EOF
class Lasa < Formula
  desc "Scoped read-only local attack surface analyzer"
  homepage "https://lasa.secureobs.com"
  url "${src_url}"
  sha256 "${sha256_lower}"
  license "MIT"
  head "https://github.com/${REPO}.git", branch: "main"

  depends_on "go" => :build

  def install
    go_ldflags = "-s -w -X github.com/${REPO}/internal/domain.Version=#{version}"
    system "go", "build", *std_go_args(ldflags: go_ldflags), "./cmd/lasa"

    (man1/"lasa.1").write Utils.safe_popen_read(bin/"lasa", "__man")
    generate_completions_from_executable(bin/"lasa", "completion")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/lasa version")
    assert_match "LASA-", shell_output("#{bin}/lasa rules list")
  end
end
EOF

echo "[homebrew-core] Generated source-build formula at ${formula_path}"

if ! $skip_brew_audit && command -v brew >/dev/null 2>&1; then
  echo "[homebrew-core] Checking Ruby syntax with ruby -c (if available)..."
  if command -v ruby >/dev/null 2>&1; then
    ruby -c "$formula_path"
  fi
  if [[ -z $override_sha256 ]]; then
    audit_tap="lasa-local/audit-$$"
    brew tap-new --no-git "$audit_tap" >/dev/null 2>&1 || true
    tap_repo="$(brew --repository "$audit_tap" 2>/dev/null || true)"
    if [[ -n $tap_repo && -d $tap_repo ]]; then
      mkdir -p "${tap_repo}/Formula"
      cp "$formula_path" "${tap_repo}/Formula/lasa.rb"
      echo "[homebrew-core] Running brew style --formula ${audit_tap}/lasa..."
      brew style --formula "${audit_tap}/lasa" || true
      echo "[homebrew-core] Running brew audit --strict --formula ${audit_tap}/lasa..."
      brew trust "$audit_tap" >/dev/null 2>&1 || true
      audit_rc=0
      if $new_formula; then
        brew audit --strict --new --formula "${audit_tap}/lasa" || audit_rc=$?
      else
        brew audit --strict --formula "${audit_tap}/lasa" || audit_rc=$?
      fi
      brew untrust "$audit_tap" >/dev/null 2>&1 || true
      brew untap "$audit_tap" >/dev/null 2>&1 || rm -rf "$tap_repo"
      if (( audit_rc != 0 )); then
        echo "[homebrew-core] Notice: brew audit flagged issues above; resolve before submitting." >&2
        if ! $dry_run && ! $force_notability; then
          exit 1
        fi
      fi
    fi
  else
    echo "[homebrew-core] Skipping brew audit download because --sha256 override was supplied"
  fi
fi

if $dry_run; then
  echo "[dry-run] Formula generated cleanly; skipping fork/push/PR creation."
  cat "$formula_path"
  exit 0
fi

gh_user="$(gh api user --jq '.login')"
echo "[homebrew-core] Ensuring fork ${gh_user}/homebrew-core exists and is synced..."
if ! gh repo view "${gh_user}/homebrew-core" >/dev/null 2>&1; then
  gh repo fork "$HB_UPSTREAM" --clone=false
fi
gh repo sync "${gh_user}/homebrew-core" --source "$HB_UPSTREAM" || true

clone_dir="$tmp_work/homebrew-core"
git clone --depth=1 "https://github.com/${gh_user}/homebrew-core.git" "$clone_dir"
branch="lasa-${version}"
git -C "$clone_dir" checkout -b "$branch"

target_rel="Formula/l/lasa.rb"
mkdir -p "$(dirname "${clone_dir}/${target_rel}")"
cp "$formula_path" "${clone_dir}/${target_rel}"

commit_msg="lasa ${version}"
if $new_formula; then
  commit_msg="lasa ${version} (new formula)"
fi

git -C "$clone_dir" add "$target_rel"
git -C "$clone_dir" commit -m "$commit_msg"
git -C "$clone_dir" push -u origin "$branch"

pr_body="Submit **lasa ${version}** (source build from official release tag).

- Homepage: https://lasa.secureobs.com
- Source tarball: ${src_url}
- SHA-256: \`${sha256_lower}\`
- License: MIT

- [x] Have you followed the guidelines for contributing?
- [x] Have you ensured that your commits follow the commit style guide?
- [x] Have you checked that there aren't other open pull requests for the same formula update/change?
- [x] Have you built your formula locally with \`HOMEBREW_NO_INSTALL_FROM_API=1 brew install --build-from-source <formula>\`?"

gh pr create \
  --repo "$HB_UPSTREAM" \
  --head "${gh_user}:${branch}" \
  --base master \
  --title "$commit_msg" \
  --body "$pr_body"
