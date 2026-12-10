#!/usr/bin/env bash
# Create an immutable release tag or confirm that an existing tag (from an
# interrupted run) already identifies the exact verified commit.
#
#   create-tag.sh TAG SHA               owner interactive/CLI session (default)
#   create-tag.sh TAG SHA --automated   release workflow on main using scoped App token
#
# Repository rulesets forbid moving or deleting v* tags for every actor.
set -euo pipefail
: "${GITHUB_REPOSITORY:?}"
tag=${1:?Usage: create-tag.sh TAG SHA [--automated]}
sha=${2:?Missing commit SHA}
mode=${3:-owner}
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo "Invalid release tag: $tag" >&2; exit 1; }
[[ $sha =~ ^[a-f0-9]{40}$ ]] || { echo 'Expected a full commit SHA' >&2; exit 1; }

case "$mode" in
  owner)
    [[ ${GITHUB_ACTIONS:-} != true ]] || { echo 'Create release tags from the owner session, or pass --automated from the release workflow on main.' >&2; exit 1; }
    owner=$(gh api "repos/$GITHUB_REPOSITORY" --jq .owner.login)
    [[ -n $owner && $(gh api user --jq .login) == "$owner" ]] || {
      echo 'Release tags require GitHub CLI authentication as the repository owner.' >&2
      exit 1
    }
    ;;
  --automated)
    [[ ${GITHUB_ACTIONS:-} == true ]] || { echo '--automated is valid only inside GitHub Actions.' >&2; exit 1; }
    [[ ${GITHUB_REF:-} == refs/heads/main ]] || { echo 'Automated tag creation requires refs/heads/main.' >&2; exit 1; }
    [[ ${GITHUB_WORKFLOW_REF:-} == "$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/heads/main" ]] || {
      echo 'Only the protected release workflow on main may create automated release tags.' >&2
      exit 1
    }
    [[ ${GITHUB_SHA:-} == "$sha" ]] || { echo 'Automated tag target SHA differs from workflow GITHUB_SHA.' >&2; exit 1; }
    ;;
  *)
    echo "Unknown mode: $mode" >&2
    exit 1
    ;;
esac

existing=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$tag" --jq "[.[] | select(.ref == \"refs/tags/$tag\")] | length")
if [[ $existing == 0 ]]; then
  gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/$tag" -f "sha=$sha" --jq .ref >/dev/null
  echo "Created $tag at $sha"
fi
tagged=$(gh api "repos/$GITHUB_REPOSITORY/commits/refs/tags/$tag" --jq .sha)
[[ $tagged == "$sha" ]] || { echo "Tag $tag identifies $tagged, not $sha" >&2; exit 1; }
echo "$tag identifies $sha"
