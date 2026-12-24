#!/usr/bin/env bash
# A release may use only an exact protected-main commit that passed the
# canonical CI verification gate and required CodeQL analysis:
# a workflow_run triggered by Linux verification on main, a push to main, or
# a manual workflow_dispatch from main.
#
# Usage: verify-release-source.sh TAG [--tag-may-be-absent]
set -euo pipefail
: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${GITHUB_REF:?}" "${GITHUB_EVENT_NAME:?}"
tag=${1:?Specify the release tag}
tag_may_be_absent=false
case ${2:-} in
  '') ;;
  --tag-may-be-absent) tag_may_be_absent=true;;
  *) echo "Unknown option: $2" >&2; exit 1;;
esac
[[ ($GITHUB_EVENT_NAME == workflow_dispatch || $GITHUB_EVENT_NAME == push || $GITHUB_EVENT_NAME == workflow_run) && $GITHUB_REF == refs/heads/main ]] || {
  echo 'Release source must be a verified main workflow_run, push to main, or manual dispatch from main.' >&2
  exit 1
}
if [[ $GITHUB_EVENT_NAME == workflow_run ]]; then
  [[ ${WORKFLOW_RUN_REPO:-} == "$GITHUB_REPOSITORY" ]] || { echo 'workflow_run repository mismatch.' >&2; exit 1; }
  [[ ${WORKFLOW_RUN_HEAD_REPO:-} == "$GITHUB_REPOSITORY" ]] || { echo 'workflow_run head repository mismatch (fork rejected).' >&2; exit 1; }
  [[ ${WORKFLOW_RUN_PATH:-} == '.github/workflows/ci.yml' ]] || { echo 'workflow_run must originate from .github/workflows/ci.yml.' >&2; exit 1; }
  [[ ${WORKFLOW_RUN_EVENT:-} == 'push' ]] || { echo 'workflow_run triggering event must be push.' >&2; exit 1; }
  [[ ${WORKFLOW_RUN_HEAD_BRANCH:-} == 'main' ]] || { echo 'workflow_run head branch must be main.' >&2; exit 1; }
  [[ ${WORKFLOW_RUN_CONCLUSION:-} == 'success' ]] || { echo 'workflow_run triggering workflow did not succeed.' >&2; exit 1; }
  if [[ -n ${WORKFLOW_RUN_HEAD_SHA:-} && ${WORKFLOW_RUN_HEAD_SHA} != "$GITHUB_SHA" ]]; then
    echo "workflow_run head_sha ($WORKFLOW_RUN_HEAD_SHA) differs from release commit ($GITHUB_SHA)." >&2
    exit 1
  fi
fi
[[ $GITHUB_SHA =~ ^[a-f0-9]{40}$ && $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
  echo 'Expected a full source SHA and stable release tag.' >&2
  exit 1
}
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]] || { echo 'Checkout differs from release commit.' >&2; exit 1; }

# matching-refs answers 200 with an empty list for a missing tag, so an API
# failure is never mistaken for absence.
existing=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$tag" --jq "[.[] | select(.ref == \"refs/tags/$tag\")] | length")
if [[ $existing == 0 && $tag_may_be_absent == true ]]; then
  :
else
  [[ $existing == 1 ]] || { echo "Release tag $tag does not exist." >&2; exit 1; }
  # The commits endpoint accepts a full ref and peels annotated tags.
  tagged_sha=$(gh api "repos/$GITHUB_REPOSITORY/commits/refs/tags/$tag" --jq .sha)
  [[ $tagged_sha == "$GITHUB_SHA" ]] || { echo 'Tag does not identify the tested release commit.' >&2; exit 1; }
fi

main_base=$(gh api "repos/$GITHUB_REPOSITORY/compare/$GITHUB_SHA...main" --jq .merge_base_commit.sha)
[[ $main_base == "$GITHUB_SHA" ]] || { echo 'Release source is no longer in main history.' >&2; exit 1; }

# Require a completed push run of the canonical CI workflow on main. Exact
# ref/repository/SHA and the stable gate job are required on its latest attempt.
query='[.workflow_runs[] | select(.event == "push" and .head_branch == "main" and .status == "completed" and .conclusion == "success")][0] | .id // empty'
run=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs" \
  -f event=push -f branch=main -f head_sha="$GITHUB_SHA" -F per_page=20 --jq "$query")
[[ $run =~ ^[0-9]+$ ]] || { echo 'No successful verification run for this main commit.' >&2; exit 1; }
run_state=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run" \
  --jq '[.head_repository.full_name,.head_sha,.head_branch,.event,.conclusion,.path] | join(" ")')
[[ $run_state == "$GITHUB_REPOSITORY $GITHUB_SHA main push success .github/workflows/ci.yml" ]] || {
  echo 'Verification run metadata does not match the release source.' >&2
  exit 1
}
gate=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/jobs?filter=latest&per_page=100" \
  --jq '[.jobs[] | select(.name == "LASA verification gate") | .conclusion] | join(" ")')
[[ $gate == success ]] || { echo 'The canonical verification gate did not pass.' >&2; exit 1; }
# Releases ship macOS builds, so native macOS qualification is required too. A
# missing or skipped job yields an empty or non-success value and is rejected.
qualification=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/jobs?filter=latest&per_page=100" \
  --jq '[.jobs[] | select(.name == "LASA cross-platform qualification") | .conclusion] | join(" ")')
[[ $qualification == success ]] || { echo 'Cross-platform qualification did not pass.' >&2; exit 1; }

# Require successful CodeQL analysis on the exact main commit unless explicitly
# disabled for private repositories without a CodeQL license.
if [[ ${REQUIRE_CODEQL:-true} == true ]]; then
  codeql_run=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/codeql.yml/runs" \
    -f event=push -f branch=main -f head_sha="$GITHUB_SHA" -F per_page=20 --jq "$query")
  [[ $codeql_run =~ ^[0-9]+$ ]] || { echo 'No successful CodeQL run for this main commit.' >&2; exit 1; }
  codeql_state=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$codeql_run" \
    --jq '[.head_repository.full_name,.head_sha,.head_branch,.event,.conclusion,.path] | join(" ")')
  [[ $codeql_state == "$GITHUB_REPOSITORY $GITHUB_SHA main push success .github/workflows/codeql.yml" ]] || {
    echo 'CodeQL run metadata does not match the release source.' >&2
    exit 1
  }
fi

# Require a completed successful SecureObs Security Scan push run on the exact
# main commit, verifying workflow identity, repository, branch, event, SHA, and
# the latest `secureobs` gate job conclusion. If the latest run on this SHA
# failed, was cancelled, or is still running, do not fall back to an earlier run.
if [[ ${REQUIRE_SECUREOBS:-true} == true ]]; then
  sec_query='[.workflow_runs[] | select(.event == "push" and .head_branch == "main" and .head_sha == "'"$GITHUB_SHA"'")] | if length == 0 then empty else .[0] | select(.status == "completed" and .conclusion == "success") | .id // empty end'
  sec_run=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/security.yml/runs" \
    -f event=push -f branch=main -f head_sha="$GITHUB_SHA" -F per_page=20 --jq "$sec_query")
  [[ $sec_run =~ ^[0-9]+$ ]] || { echo 'No successful SecureObs Security Scan run for this main commit.' >&2; exit 1; }
  sec_state=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$sec_run" \
    --jq '[.head_repository.full_name,.head_sha,.head_branch,.event,.status,.conclusion,.path] | join(" ")')
  [[ $sec_state == "$GITHUB_REPOSITORY $GITHUB_SHA main push completed success .github/workflows/security.yml" ]] || {
    echo 'SecureObs Security Scan run metadata does not match the release source.' >&2
    exit 1
  }
  sec_job=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$sec_run/jobs?filter=latest&per_page=100" \
    --jq '[.jobs[] | select(.name == "secureobs") | .conclusion] | join(" ")')
  [[ $sec_job == success ]] || { echo 'The SecureObs security gate job did not succeed.' >&2; exit 1; }
fi
