#!/usr/bin/env bash
# Wait briefly for CodeQL push analysis on a verified main commit to complete.
set -euo pipefail
: "${GITHUB_REPOSITORY:?}"
sha=${1:?Usage: wait-for-codeql.sh SHA [TIMEOUT_MINUTES]}
timeout=${2:-35}
[[ $sha =~ ^[a-f0-9]{40}$ ]] || { echo 'Expected a full commit SHA' >&2; exit 1; }
deadline=$(( $(date +%s) + timeout * 60 ))
while :; do
  state=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/codeql.yml/runs" \
    -f event=push -f branch=main -f head_sha="$sha" -F per_page=20 \
    --jq '[.workflow_runs[] | select(.event == "push" and .head_branch == "main") | .status] | if length == 0 then "missing" elif all(. == "completed") then "completed" else "running" end')
  if [[ $state == completed ]]; then
    echo "CodeQL finished for $sha"
    exit 0
  fi
  if (( $(date +%s) >= deadline )); then
    echo "Timed out after $timeout minutes waiting for CodeQL on $sha (state: $state)" >&2
    exit 1
  fi
  echo "CodeQL on $sha: $state; checking again in 20 seconds"
  sleep 20
done
