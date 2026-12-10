#!/usr/bin/env bash
# Safe, local release dry-run with ephemeral signing keys.
# Builds all package formats, signs APT/RPM/Arch/Alpine repositories and the
# release manifest in an isolated preview directory, verifies signatures, and
# performs ZERO production publication.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

version=${1:-$(make -s print-version)}
preview_dir=${PREVIEW_DIR:-.build/distribution-preview}

echo "== Building binaries, SBOMs, and all package formats for $version"
VERSION="$version" LASA_ALL_PACKAGES=1 make packages
bash scripts/verify-packages.sh "$version"

work=$(mktemp -d)
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"
cleanup() { gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

echo "== Generating ephemeral dry-run signing keys (never used in production)"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'LASA dry-run <dryrun@example.invalid>' rsa3072 sign 1y 2>/dev/null
primary_fpr=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')
openssl genrsa -out "$work/alpine.rsa" 4096 2>/dev/null
openssl rsa -in "$work/alpine.rsa" -pubout -out "$work/lasa@secureobs.com.rsa.pub" 2>/dev/null

rm -rf "$preview_dir"
mkdir -p "$preview_dir"
printf 'lasa.secureobs.com\n' > "$preview_dir/CNAME"

echo "== Staging signed multi-distribution preview in $preview_dir"
APT_SIGNING_FINGERPRINT="$primary_fpr" \
ALPINE_SIGNING_KEY_FILE="$work/alpine.rsa" \
ALPINE_SIGNING_PUB_FILE="$work/lasa@secureobs.com.rsa.pub" \
ALPINE_SIGNING_KEY_NAME="lasa@secureobs.com.rsa.pub" \
  bash scripts/publish-distribution.sh "$preview_dir" dist "$version" jasonachkar/lasa https://lasa.secureobs.com/apt

echo "== Verifying staged signatures and layout"
gpg --batch --export "$primary_fpr" > "$work/keyring.gpg"
gpgv --keyring "$work/keyring.gpg" "$preview_dir/apt/dists/stable/InRelease" 2>/dev/null
gpgv --keyring "$work/keyring.gpg" "$preview_dir/releases/stable.json.asc" "$preview_dir/releases/stable.json" 2>/dev/null
if [[ -f "$preview_dir/rpm/x86_64/repodata/repomd.xml.asc" ]]; then
  gpgv --keyring "$work/keyring.gpg" "$preview_dir/rpm/x86_64/repodata/repomd.xml.asc" "$preview_dir/rpm/x86_64/repodata/repomd.xml" 2>/dev/null
fi
if [[ -f "$preview_dir/arch/x86_64/lasa.db.sig" ]]; then
  gpgv --keyring "$work/keyring.gpg" "$preview_dir/arch/x86_64/lasa.db.sig" "$preview_dir/arch/x86_64/lasa.db" 2>/dev/null
fi
test -s "$preview_dir/alpine/x86_64/APKINDEX.tar.gz"
test -s "$preview_dir/install.sh"
test -s "$preview_dir/install-apt.sh"
test -s "$preview_dir/Formula/lasa.rb"
bash -n "$preview_dir/install.sh"
bash -n "$preview_dir/install-apt.sh"

echo
echo "PASS: dry-run distribution preview created in $preview_dir (no production publication performed)"
du -sh "$preview_dir"/*
