#!/usr/bin/env bash
# Print customer-facing release notes for VERSION.
#   notes.sh VERSION                   extracts from CHANGELOG.md (strict; legacy compatible)
#   notes.sh --auto VERSION PREV TARGET [PRS_JSON]  automated notes via notes.py
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
if [[ ${1:-} == --auto ]]; then
  version=${2:?Usage: notes.sh --auto VERSION [PREV_SHA] [TARGET_SHA] [PRS_JSON]}
  prev=${3:-}
  target=${4:-HEAD}
  prs=${5:-}
  args=(--repo "$(cd "$script_dir/../.." && pwd)" --version "$version" --previous-sha "$prev" --target-sha "$target")
  if [[ -n $prs ]]; then args+=(--prs-json "$prs"); fi
  exec python3 -I "$script_dir/notes.py" "${args[@]}"
fi
version=${1:?Usage: notes.sh VERSION}
cd "$script_dir/../.."
notes=$(awk -v v="$version" '
  /^## / { if (found) exit; if (index($0, "## " v " — ") == 1) { found=1; next } }
  found { print }' CHANGELOG.md)
[[ -n ${notes//[[:space:]]/} ]] || { echo "CHANGELOG has no notes for $version" >&2; exit 1; }
printf '%s\n' "$notes"
