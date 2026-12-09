#!/usr/bin/env bash
# Commit versioned documentation to a distribution branch. Pushing is separate.
set -euo pipefail
umask 077
site=$(cd "${1:?Usage: publish-docs.sh SITE VERSION [BUILD_DIR]}" && pwd -P)
version=${2:?Missing documentation version}
root=$(cd "$(dirname "$0")/.." && pwd -P)
build=${3:-}

if [[ $(git -C "$site" rev-parse --show-toplevel) != "$site" ]]; then
  echo 'Use the root of a distribution checkout.' >&2
  exit 1
fi
git -C "$site" symbolic-ref --quiet HEAD >/dev/null
if [[ -n $(git -C "$site" status --porcelain) ]]; then
  echo 'Commit the staged package repository before generating documentation.' >&2
  exit 1
fi
if ! versions=$(git -C "$site" show "HEAD:versions.json" 2>/dev/null); then versions='[]'; fi
printf '%s\n' "$versions" | python3 "$root/scripts/check-docs-version.py" "$version" /dev/stdin
if [[ -z $build ]]; then
  LASA_DOCS_VERSION="$version" ASTRO_TELEMETRY_DISABLED=1 npm --prefix "$root/docs-site" run build
  build="$root/docs-site/dist"
fi
paths=$(python3 "$root/scripts/stage-docs.py" "$site" "$build" "$version")
while IFS= read -r path; do
  git -C "$site" add -- "$path"
done <<< "$paths"
if ! git -C "$site" diff --cached --quiet; then
  git -C "$site" commit --quiet -m "Publish LASA $version documentation"
  printf 'Staged LASA %s documentation in %s\n' "$version" "$site"
fi
