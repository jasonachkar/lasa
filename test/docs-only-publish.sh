#!/usr/bin/env bash
# End-to-end test for documentation-only publication (publish-docs-only.sh):
# verifies that website-only updates republish the current version without
# modifying APT/RPM/Arch/Alpine repositories, Formula, manifest, or installers.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

remote="$work/remote.git"
seed="$work/seed"
docs="$work/docs"
git init --bare -q -b main "$remote"
git clone -q "$remote" "$seed"
git -C "$seed" config user.name Test
git -C "$seed" config user.email test@example.invalid

mkdir -p "$seed/apt/dists/stable" "$seed/rpm/x86_64" "$seed/arch/x86_64" "$seed/alpine/x86_64" "$seed/Formula" "$seed/releases" "$seed/0.2.2"
printf 'signed-inrelease\n' > "$seed/apt/dists/stable/InRelease"
printf 'signed-rpm\n' > "$seed/rpm/x86_64/repomd.xml"
printf 'signed-arch\n' > "$seed/arch/x86_64/lasa.db"
printf 'signed-apk\n' > "$seed/alpine/x86_64/APKINDEX.tar.gz"
printf 'class Lasa < Formula\n  version "0.2.2"\nend\n' > "$seed/Formula/lasa.rb"
printf '{"version":"0.2.2"}\n' > "$seed/releases/stable.json"
printf '#!/usr/bin/env bash\n' > "$seed/install.sh"
printf '#!/usr/bin/env bash\n' > "$seed/install-apt.sh"
printf 'lasa.secureobs.com\n' > "$seed/CNAME"
: > "$seed/.nojekyll"
printf '[{"version":"0.2.2","title":"0.2.2","aliases":["latest","current"]}]\n' > "$seed/versions.json"
printf '<html>old</html>\n' > "$seed/0.2.2/index.html"
git -C "$seed" add --all
git -C "$seed" commit -qm "Initial distribution state"
git -C "$seed" push -q origin main

mkdir -p "$docs/installation"
printf '{"version":"0.2.2"}\n' > "$docs/build-info.json"
printf '<html>updated docs</html>\n' > "$docs/index.html"
printf '<html>install</html>\n' > "$docs/installation/index.html"

# Dummy deploy key (local path remote does not invoke ssh).
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
deploy_key=$(cat "$work/key")

# 1. Version mismatch must be rejected.
if DISTRIBUTION_DEPLOY_KEY="$deploy_key" \
   DISTRIBUTION_REPOSITORY=example/homebrew-lasa \
   DISTRIBUTION_BRANCH=main \
   DISTRIBUTION_REMOTE="$remote" \
   bash "$root/scripts/release/publish-docs-only.sh" "$docs" "0.9.9" >/dev/null 2>&1; then
  echo "FAIL: publish-docs-only accepted mismatched version" >&2
  exit 1
fi

# 2. Matching current version succeeds and preserves all protected package files.
before=$(git --git-dir="$remote" rev-parse main)
DISTRIBUTION_DEPLOY_KEY="$deploy_key" \
DISTRIBUTION_REPOSITORY=example/homebrew-lasa \
DISTRIBUTION_BRANCH=main \
DISTRIBUTION_REMOTE="$remote" \
  bash "$root/scripts/release/publish-docs-only.sh" "$docs" "0.2.2"

after=$(git --git-dir="$remote" rev-parse main)
test "$before" != "$after"
git --git-dir="$remote" diff --exit-code "$before" "$after" -- apt rpm arch alpine Formula releases install.sh install-apt.sh CNAME .nojekyll
git --git-dir="$remote" show "$after:0.2.2/index.html" | grep -q "updated docs"
echo "PASS: documentation-only publication refreshes current docs while keeping all package repositories immutable"
