#!/usr/bin/env bash
# Wait with a bounded timeout for the SecureObs Security Scan push workflow on a
# verified main commit to complete. The release source verification script then
# requires its latest completed run and `secureobs` job to have succeeded.
set -euo pipefail
: "${GITHUB_REPOSITORY:?}"
sha=${1:?Usage: wait-for-security.sh SHA [TIMEOUT_MINUTES] [POLL_SECONDS]}
timeout=${2:-35}
poll=${3:-20}
[[ $sha =~ ^[a-f0-9]{40}$ ]] || { echo 'Expected a full commit SHA' >&2; exit 1; }
[[ $timeout =~ ^[0-9]+$ && $poll =~ ^[0-9]+$ ]] || { echo 'Expected integer timeout and poll seconds' >&2; exit 1; }
deadline=$(( $(date +%s) + timeout * 60 ))
while :; do
  state=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/security.yml/runs" \
    -f event=push -f branch=main -f head_sha="$sha" -F per_page=20 \
    --jq '[.workflow_runs[] | select(.event == "push" and .head_branch == "main" and .head_sha == "'"$sha"'") | .status] | if length == 0 then "missing" elif all(. == "completed") then "completed" else "running" end')
  if [[ $state == completed ]]; then
    echo "SecureObs Security Scan finished for $sha"
    exit 0
  fi
  if (( $(date +%s) >= deadline )); then
    echo "Timed out after $timeout minutes waiting for SecureObs Security Scan on $sha (state: $state)" >&2
    exit 1
  fi
  echo "SecureObs Security Scan on $sha: $state; checking again in ${poll}s"
  sleep "$poll"
done
