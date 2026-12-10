#!/usr/bin/env bash
# Explicit owner bootstrap for Alpine APK RSA-4096 signing.
# Generates an RSA-4096 signing keypair for Alpine APK packages/indexes, stores
# ONLY the private key in the protected `release` environment secret
# ALPINE_SIGNING_KEY, and writes the public key + pinned SHA-256 into
# deploy/alpine/ for commit via pull request.
#
# Never run in CI; run explicitly by the repository owner.
set -euo pipefail
umask 077

repo=${1:-jasonachkar/lasa}
key_name=lasa@secureobs.com.rsa.pub
root=$(cd "$(dirname "$0")/.." && pwd)

for tool in gh openssl sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done

gh auth status --hostname github.com >/dev/null 2>&1 || { echo 'Log in first: gh auth login' >&2; exit 1; }
owner=$(gh api "repos/$repo" --jq .owner.login)
login=$(gh api user --jq .login)
[[ $login == "$owner" ]] || { echo "Log in as repository owner $owner (currently $login)" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

openssl genrsa -out "$work/alpine.rsa" 4096 2>/dev/null
openssl rsa -in "$work/alpine.rsa" -pubout -out "$work/$key_name" 2>/dev/null
sha=$(sha256sum "$work/$key_name" | awk '{print $1}')

gh secret set ALPINE_SIGNING_KEY --env release --repo "$repo" < "$work/alpine.rsa"
rm -f "$work/alpine.rsa"

mkdir -p "$root/deploy/alpine"
install -m 0644 "$work/$key_name" "$root/deploy/alpine/$key_name"
printf '%s\n' "$sha" > "$root/deploy/alpine/key-sha256"

printf 'Stored ALPINE_SIGNING_KEY in the protected release environment of %s.\n' "$repo"
printf 'Wrote public key to deploy/alpine/%s (SHA-256: %s).\n' "$key_name" "$sha"
printf 'Commit deploy/alpine/ via pull request so releases sign and publish Alpine APK repositories.\n'
