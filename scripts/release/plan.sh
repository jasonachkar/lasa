#!/usr/bin/env bash
# Wrapper around scripts/release/plan.py preserving legacy modes (push, dispatch,
# identify) while adding full automated release planning (auto).
#
#   plan.sh auto COMMIT [--releases-json F] [--prs-json F] [--site-versions-json F] [--site-manifest-json F]
#   plan.sh push COMMIT        legacy CHANGELOG-based release check
#   plan.sh dispatch COMMIT V  manual retry/override for version V
#   plan.sh identify           read CHANGELOG.md from standard input
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
mode=${1:?Usage: plan.sh auto|push|dispatch COMMIT [ARGS...], or plan.sh identify}
semver='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
identify() {
  sed -n -E "s/^## ($semver) — .+ \\([0-9]{4}-[0-9]{2}-[0-9]{2}\\)\$/\\1/p" | sed -n '1p'
}
if [[ $mode == identify ]]; then
  identify
  exit
fi
if [[ $mode == auto ]]; then
  commit=${2:?Missing commit}
  shift 2
  exec python3 -I "$root/plan.py" --commit "$commit" --mode auto "$@"
fi
commit=$(git rev-parse --verify "${2:?Missing commit}^{commit}")
newest() { git show "$1:CHANGELOG.md" 2>/dev/null | identify; }
greater() { [[ $1 != "$2" && $(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1) == "$1" ]]; }
current=$(newest "$commit")
case $mode in
  push)
    [[ -n $current ]] || exit 0
    previous=$(newest "$commit^" || true)
    if [[ -n $previous ]] && ! greater "$current" "$previous"; then
      exit 0
    fi
    ;;
  dispatch)
    requested=${3:?Missing version}
    [[ $requested =~ ^$semver$ ]] || { echo "Invalid version: $requested" >&2; exit 1; }
    if [[ -n ${LASA_AUTO_DISPATCH:-} ]]; then
      exec python3 -I "$root/plan.py" --commit "$commit" --mode dispatch --requested-version "$requested" --format version
    fi
    [[ $current == "$requested" ]] || { echo "Commit's newest CHANGELOG release is ${current:-none}, not $requested" >&2; exit 1; }
    ;;
  *) echo "Unknown mode: $mode" >&2; exit 1;;
esac
if tagged=$(git rev-parse -q --verify "refs/tags/v$current^{commit}"); then
  [[ $tagged == "$commit" ]] || { echo "Tag v$current already identifies a different commit ($tagged)" >&2; exit 1; }
fi
printf '%s\n' "$current"
