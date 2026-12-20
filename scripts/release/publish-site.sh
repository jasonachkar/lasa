#!/usr/bin/env bash
# Publish verified release packages to the signed APT repository, refresh the
# Homebrew formula and installer, deploy the versioned documentation, and push
# the distribution site. Runs in the release workflow's protected environment.
#
#   publish-site.sh VERSION ASSET_DIR DOCS_DIR
#
# Environment (secrets come only from the `release` environment):
#   APT_SIGNING_SUBKEY               armored secret export of ONLY the CI signing subkey
#   DISTRIBUTION_DEPLOY_KEY          SSH key with write access to the distribution repo
#   APT_SIGNING_FINGERPRINT          pinned primary fingerprint (repository variable)
#   APT_SIGNING_SUBKEY_FINGERPRINT   CI signing subkey fingerprint (repository variable)
#   DISTRIBUTION_REPOSITORY, DISTRIBUTION_BRANCH, APT_REPOSITORY_URL, GITHUB_REPOSITORY
#   DISTRIBUTION_REMOTE              optional Git URL override (tests)
#   SERVED_SITE_URL                  optional; when set, wait until it serves the push
set -euo pipefail
umask 077
trap 'printf "Site publication failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
version=${1:?Usage: publish-site.sh VERSION ASSET_DIR DOCS_DIR}
assets=$(cd "${2:?Missing asset directory}" && pwd)
docs=$(cd "${3:?Missing built documentation directory}" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
: "${APT_SIGNING_SUBKEY:?}" "${DISTRIBUTION_DEPLOY_KEY:?}" "${APT_SIGNING_FINGERPRINT:?}" "${APT_SIGNING_SUBKEY_FINGERPRINT:?}"
: "${DISTRIBUTION_REPOSITORY:?}" "${DISTRIBUTION_BRANCH:?}" "${APT_REPOSITORY_URL:?}" "${GITHUB_REPOSITORY:?}"
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo "Invalid version: $version" >&2; exit 1; }
[[ $DISTRIBUTION_REPOSITORY =~ ^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$ && $DISTRIBUTION_BRANCH =~ ^[A-Za-z0-9._/-]+$ ]] || { echo 'Invalid distribution repository or branch' >&2; exit 1; }
primary=$APT_SIGNING_FINGERPRINT
subkey=$APT_SIGNING_SUBKEY_FINGERPRINT
[[ $primary == "$(cat "$root/deploy/apt/primary-fingerprint")" ]] || { echo 'APT_SIGNING_FINGERPRINT differs from the fingerprint pinned in the source tree' >&2; exit 1; }

work=$(mktemp -d)
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"
cleanup() { gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

# 1. Signing material: the primary must be an offline stub, the subkey usable.
printf '%s\n' "$APT_SIGNING_SUBKEY" | gpg --batch --quiet --import 2>/dev/null
secret=$(gpg --batch --with-colons --fixed-list-mode --list-secret-keys)
primaries=$(awk -F: '$1=="sec"{p=1;next} p&&$1=="fpr"{print $10;p=0}' <<< "$secret")
[[ $primaries == "$primary" ]] || { echo 'The CI signing secret belongs to an unexpected primary key' >&2; exit 1; }
primary_secret=$(awk -F: '$1=="sec"{print $15; exit}' <<< "$secret")
[[ $primary_secret == '#' ]] || { echo 'Refusing to publish: the CI secret contains the primary private key. Store only the signing subkey.' >&2; exit 1; }
subkey_record=$(awk -F: '$1=="ssb"{v=$2;e=$7;c=$12;s=$15;n=1;next} n&&$1=="fpr"{print $10":"v":"e":"c":"s;n=0}' <<< "$secret" | grep "^$subkey:" || true)
[[ -n $subkey_record ]] || { echo "The CI signing secret lacks subkey $subkey" >&2; exit 1; }
IFS=: read -r _ validity expires capabilities serial <<< "$subkey_record"
[[ $capabilities == *s* && $serial != '#' ]] || { echo "Subkey $subkey is not a usable signing key" >&2; exit 1; }
case $validity in r|e|i|n|d) echo "Subkey $subkey is revoked, expired or invalid" >&2; exit 1;; esac
if [[ -n $expires ]] && (( expires < $(date +%s) + 14 * 86400 )); then
  echo "Subkey $subkey expires within 14 days; rotate it with scripts/setup-ci-publishing.sh --rotate" >&2
  exit 1
fi
# Installed clients learn about the subkey through the packaged keyring, so
# publishing with a subkey the package does not carry would lock them out.
bash "$root/scripts/release/check-keyring.sh" "$root/deploy/apt/lasa-archive-keyring.asc" "$primary" "$subkey"
gpg --batch --armor --export "$primary" > "$work/public.asc"
bash "$root/scripts/release/check-keyring.sh" "$work/public.asc" "$primary" "$subkey"
python3 -I "$root/scripts/release/dearmor.py" "$root/deploy/apt/lasa-archive-keyring.asc" "$work/expected.gpg"
for arch in amd64 arm64; do
  dpkg-deb --fsys-tarfile "$assets/lasa_${version}_${arch}.deb" | tar -xOf - ./usr/share/keyrings/lasa-archive-keyring.gpg > "$work/packaged-$arch.gpg"
  cmp "$work/packaged-$arch.gpg" "$work/expected.gpg" || { echo "The $arch package does not carry the committed APT keyring" >&2; exit 1; }
done

# 2. Distribution checkout over SSH with a pinned GitHub host key.
printf '%s\n' "$DISTRIBUTION_DEPLOY_KEY" > "$work/deploy-key"
unset APT_SIGNING_SUBKEY DISTRIBUTION_DEPLOY_KEY
chmod 0600 "$work/deploy-key"
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/deploy-key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes"
remote=${DISTRIBUTION_REMOTE:-git@github.com:$DISTRIBUTION_REPOSITORY.git}
site="$work/site"
git clone --quiet --branch "$DISTRIBUTION_BRANCH" "$remote" "$site"
git -C "$site" config user.name 'LASA release automation'
git -C "$site" config user.email '41898282+github-actions[bot]@users.noreply.github.com'
before=$(git -C "$site" rev-parse HEAD)

# 3. Packages, signed indexes, formula, release manifest and installers.
# Preserve the exact published index on a retry, including a migration
# signature the owner may have added after the first subkey-signed release.
alpine_env=()
if [[ -n ${ALPINE_SIGNING_KEY:-} && -s "$root/deploy/alpine/lasa@secureobs.com.rsa.pub" && -s "$root/deploy/alpine/key-sha256" ]]; then
  printf '%s\n' "$ALPINE_SIGNING_KEY" > "$work/alpine.rsa"
  chmod 0600 "$work/alpine.rsa"
  expected_alpine_sha=$(cat "$root/deploy/alpine/key-sha256")
  actual_alpine_sha=$(sha256sum "$root/deploy/alpine/lasa@secureobs.com.rsa.pub" | awk '{print $1}')
  [[ $actual_alpine_sha == "$expected_alpine_sha" ]] || { echo 'Committed Alpine public key does not match deploy/alpine/key-sha256' >&2; exit 1; }
  openssl rsa -in "$work/alpine.rsa" -pubout -out "$work/alpine-derived.pub" 2>/dev/null
  cmp "$work/alpine-derived.pub" "$root/deploy/alpine/lasa@secureobs.com.rsa.pub" || { echo 'ALPINE_SIGNING_KEY secret does not match deploy/alpine/lasa@secureobs.com.rsa.pub' >&2; exit 1; }
  alpine_env=(
    "ALPINE_SIGNING_KEY_FILE=$work/alpine.rsa"
    "ALPINE_SIGNING_PUB_FILE=$root/deploy/alpine/lasa@secureobs.com.rsa.pub"
    "ALPINE_SIGNING_KEY_NAME=lasa@secureobs.com.rsa.pub"
  )
fi
unset ALPINE_SIGNING_KEY

packages_current() {
  grep -Fxq "  version \"$version\"" "$site/Formula/lasa.rb" 2>/dev/null || return 1
  local arch package digest
  for arch in amd64 arm64; do
    package="lasa_${version}_${arch}.deb"
    cmp -s "$assets/$package" "$site/apt/pool/main/l/lasa/$package" || return 1
    digest=$(sha256sum "$assets/$package")
    grep -Fxq "SHA256: ${digest%% *}" "$site/apt/dists/stable/main/binary-$arch/Packages" || return 1
  done
  gpgv --keyring "$work/expected.gpg" "$site/apt/dists/stable/InRelease" 2>/dev/null || return 1
  [[ -s "$site/install.sh" && -s "$site/install.ps1" && -s "$site/releases/stable.json" && -s "$site/releases/stable.json.asc" ]] || return 1
  gpgv --keyring "$work/expected.gpg" "$site/releases/stable.json.asc" "$site/releases/stable.json" 2>/dev/null
}
if packages_current; then
  echo "Signed package repository already contains LASA $version"
else
  source_rev=${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}
  env "${alpine_env[@]}" APT_SIGNING_KEYS="$subkey!" LASA_SOURCE_REVISION="$source_rev" \
    bash "$root/scripts/publish-distribution.sh" "$site" "$assets" "$version" "$GITHUB_REPOSITORY" "$APT_REPOSITORY_URL"
fi
# Clients verify with exactly the packaged keyring; so does this check.
gpgv --keyring "$work/expected.gpg" "$site/apt/dists/stable/InRelease" 2>/dev/null
if [[ -s "$site/releases/stable.json.asc" ]]; then
  gpgv --keyring "$work/expected.gpg" "$site/releases/stable.json.asc" "$site/releases/stable.json" 2>/dev/null
fi
if [[ -s "$site/rpm/x86_64/repodata/repomd.xml.asc" ]]; then
  gpgv --keyring "$work/expected.gpg" "$site/rpm/x86_64/repodata/repomd.xml.asc" "$site/rpm/x86_64/repodata/repomd.xml" 2>/dev/null
fi
if [[ -s "$site/arch/x86_64/lasa.db.sig" ]]; then
  gpgv --keyring "$work/expected.gpg" "$site/arch/x86_64/lasa.db.sig" "$site/arch/x86_64/lasa.db" 2>/dev/null
fi
git -C "$site" add --all
if ! git -C "$site" diff --cached --quiet; then
  git -C "$site" commit --quiet -m "Publish LASA v$version packages"
fi

# 4. Stage the documentation built before loading publishing credentials.
# Release retries keep documentation-only updates for the same version.
if [[ -s "$site/$version/index.html" && -s "$site/latest/index.html" && -s "$site/current/index.html" ]] &&
    python3 -I - "$site/versions.json" "$version" <<'PY'
import json
from pathlib import Path
import sys

index, version = Path(sys.argv[1]), sys.argv[2]
versions = json.loads(index.read_text()) if index.is_file() else []
sys.exit(0 if any(entry["version"] == version and {"latest", "current"} <= set(entry["aliases"])
                  for entry in versions) else 1)
PY
then
  echo "Keeping published LASA $version documentation"
else
  bash "$root/scripts/publish-docs.sh" "$site" "$version" "$docs"
fi

# 5. Single-source-of-truth version consistency check + fast-forward push.
python3 -I "$root/scripts/release/verify-version-consistency.py" "$version" --site "$site"
after=$(git -C "$site" rev-parse HEAD)
if [[ $after == "$before" ]]; then
  echo "Distribution already contains LASA $version; nothing to push."
else
  git -C "$site" push --quiet origin "HEAD:refs/heads/$DISTRIBUTION_BRANCH"
  echo "Pushed LASA $version to $DISTRIBUTION_REPOSITORY ($before..$after)"
fi

# 6. Confirm what customers download is what was just signed.
if [[ -n ${SERVED_SITE_URL:-} ]]; then
  expected=$(git -C "$site" show HEAD:apt/dists/stable/InRelease)
  expected_manifest=$(git -C "$site" show HEAD:releases/stable.json)
  for attempt in $(seq 1 40); do
    served=$(curl --proto '=https' --tlsv1.2 -fsS -H 'Cache-Control: no-cache' "${SERVED_SITE_URL%/}/apt/dists/stable/InRelease?run=$attempt" || true)
    served_manifest=$(curl --proto '=https' --tlsv1.2 -fsS -H 'Cache-Control: no-cache' "${SERVED_SITE_URL%/}/releases/stable.json?run=$attempt" || true)
    versions=$(curl --proto '=https' --tlsv1.2 -fsS -H 'Cache-Control: no-cache' "${SERVED_SITE_URL%/}/versions.json?run=$attempt" || true)
    if [[ $served == "$expected" && $served_manifest == "$expected_manifest" ]] && grep -q "\"$version\"" <<< "$versions"; then
      echo "Served site matches the published LASA $version index, updater manifest, and documentation"
      exit 0
    fi
    echo "Waiting for GitHub Pages to serve the new site (attempt $attempt/40)"
    sleep 30
  done
  echo 'The pushed site was not served within 20 minutes; check the Pages build of the distribution repository' >&2
  exit 1
fi
