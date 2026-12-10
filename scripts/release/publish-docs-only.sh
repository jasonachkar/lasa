#!/usr/bin/env bash
# Publish a documentation-only website update for the currently deployed LASA
# version without creating a release tag, rebuilding binaries, or loading
# package signing keys.
#
#   publish-docs-only.sh DOCS_DIR [EXPECTED_VERSION]
#
# Environment:
#   DISTRIBUTION_DEPLOY_KEY    SSH deploy key for the distribution repo
#   DISTRIBUTION_REPOSITORY    e.g. jasonachkar/homebrew-lasa
#   DISTRIBUTION_BRANCH        e.g. main
#   DISTRIBUTION_REMOTE        optional Git URL override (tests)
#   SERVED_SITE_URL            optional; wait until served build-info matches
set -euo pipefail
umask 077
trap 'printf "Documentation-only publication failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
docs=$(cd "${1:?Usage: publish-docs-only.sh DOCS_DIR [EXPECTED_VERSION]}" && pwd)
expected_version=${2:-}
root=$(cd "$(dirname "$0")/../.." && pwd)
: "${DISTRIBUTION_DEPLOY_KEY:?}" "${DISTRIBUTION_REPOSITORY:?}" "${DISTRIBUTION_BRANCH:?}"
[[ $DISTRIBUTION_REPOSITORY =~ ^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$ && $DISTRIBUTION_BRANCH =~ ^[A-Za-z0-9._/-]+$ ]] || {
  echo 'Invalid distribution repository or branch' >&2
  exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

printf '%s\n' "$DISTRIBUTION_DEPLOY_KEY" > "$work/deploy-key"
unset DISTRIBUTION_DEPLOY_KEY
chmod 0600 "$work/deploy-key"
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/deploy-key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes"
remote=${DISTRIBUTION_REMOTE:-git@github.com:$DISTRIBUTION_REPOSITORY.git}
site="$work/site"
git clone --quiet --branch "$DISTRIBUTION_BRANCH" "$remote" "$site"
git -C "$site" config user.name 'LASA documentation automation'
git -C "$site" config user.email '41898282+github-actions[bot]@users.noreply.github.com'
before=$(git -C "$site" rev-parse HEAD)

[[ -s "$site/versions.json" ]] || { echo 'Distribution repository has no versions.json; run a full release first.' >&2; exit 1; }
version=$(python3 -I - "$site/versions.json" <<'PY'
import json
from pathlib import Path
import sys
entries = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for e in entries:
    if "latest" in (e.get("aliases") or []):
        print(e["version"])
        sys.exit(0)
sys.exit("No latest documentation version found in versions.json")
PY
)
if [[ -n $expected_version && $version != "$expected_version" ]]; then
  echo "Distribution latest documentation version ($version) differs from expected ($expected_version); refusing to overwrite." >&2
  exit 1
fi

bash "$root/scripts/publish-docs.sh" "$site" "$version" "$docs"

# Enforce strict isolation: docs-only publication must NEVER modify signed
# package repositories, Homebrew formula, release manifests, or installers.
protected=()
for p in apt rpm arch alpine Formula releases install.sh install-apt.sh CNAME .nojekyll; do
  if [[ -e "$site/$p" ]] || git -C "$site" cat-file -e "$before:$p" 2>/dev/null; then
    protected+=("$p")
  fi
done
if (( ${#protected[@]} > 0 )); then
  git -C "$site" diff --exit-code "$before" HEAD -- "${protected[@]}" || {
    echo 'Refusing to push: documentation publication modified protected package or site files.' >&2
    exit 1
  }
fi

after=$(git -C "$site" rev-parse HEAD)
if [[ $after == "$before" ]]; then
  echo "Documentation for LASA $version is already up to date; nothing to push."
  exit 0
fi
git -C "$site" push --quiet origin "HEAD:refs/heads/$DISTRIBUTION_BRANCH"
echo "Published documentation refresh for LASA $version ($before..$after)"

if [[ -n ${SERVED_SITE_URL:-} ]]; then
  expected_info=$(git -C "$site" show "HEAD:$version/build-info.json")
  for attempt in $(seq 1 30); do
    served=$(curl --proto '=https' --tlsv1.2 -fsS -H 'Cache-Control: no-cache' "${SERVED_SITE_URL%/}/$version/build-info.json?run=$attempt" || true)
    if [[ $served == "$expected_info" ]]; then
      echo "Served documentation matches published LASA $version build-info.json"
      exit 0
    fi
    echo "Waiting for GitHub Pages to serve updated LASA $version docs (attempt $attempt/30)"
    sleep 20
  done
  echo 'Updated documentation was not served within 10 minutes; check the Pages build of the distribution repository.' >&2
  exit 1
fi
