#!/usr/bin/env bash
# Exercise the production retry step against synthetic GitHub responses.
set -euo pipefail
cd "$(dirname "$0")/../.."
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
python3 - <<'PY' > "$temp/step.sh"
import yaml
with open(".github/workflows/release.yml") as workflow:
    job = yaml.safe_load(workflow)["jobs"]["retry-macos-capacity"]
assert job["permissions"] == {"actions": "write", "checks": "read"}
assert len(job["steps"]) == 1
print(job["steps"][0]["run"])
PY

export GITHUB_REPOSITORY=example/lasa
export RUN_ID=42
fixture='{"jobs":[
  {"name":"LASA verification gate","conclusion":"success"},
  {"name":"LASA cross-platform qualification","conclusion":"failure"},
  {"name":"macos / native","id":11,"conclusion":"cancelled","runner_id":0,"runner_name":"","steps":[]},
  {"name":"macos-publishing-bootstrap","id":12,"conclusion":"cancelled","runner_id":0,"runner_name":"","steps":[]}
]}'
gh() {
  case "$*" in
    'api --paginate repos/example/lasa/actions/runs/42/jobs?filter=latest&per_page=100')
      jq '.jobs |= map(.run_attempt = 1)' <<< "$fixture" | jq "$change" ;;
    'api repos/example/lasa/check-runs/1'[12]/annotations)
      if [[ $2 == *"/$manual/annotations" ]]; then
        echo '[{"message":"The operation was canceled."}]'
      else
        echo '[{"message":"The job was not acquired by Runner of type hosted even after multiple attempts"}]'
      fi ;;
    'api --method POST repos/example/lasa/actions/'*)
      echo "${4#repos/example/lasa/actions/}" >> "$temp/posts" ;;
    *) echo "Unexpected GitHub request: $*" >&2; exit 1 ;;
  esac
}

check() {
  local change=$1 expected=${2:-} manual=${3:-none}
  : > "$temp/posts"
  # shellcheck source=/dev/null
  (source "$temp/step.sh")
  if [[ $(cat "$temp/posts") != "$expected" ]]; then
    echo "Unexpected retry for $change (expected '$expected')" >&2
    exit 1
  fi
}
check '.' 'runs/42/rerun-failed-jobs'
check '.jobs[3].conclusion = "success"' 'jobs/11/rerun'
check '.jobs[2].conclusion = "success"' 'jobs/12/rerun'
check '.' '' 12
check '.jobs[2].runner_id = 7'
check '.jobs[2].steps = [{"name":"Build"}]'
check '.jobs[2].conclusion = "failure"'
check '.jobs[0].conclusion = "failure"'
check '.jobs[1].conclusion = "success"'
check '.jobs[2].name = "windows / native"'
check '.jobs[].run_attempt = 2'
echo "PASS: macOS runner recovery"
