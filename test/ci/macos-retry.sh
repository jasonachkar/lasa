#!/usr/bin/env bash
# Execute the real workflow scripts with fixture events and a local GitHub mock.
set -euo pipefail
cd "$(dirname "$0")/../.."
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
python3 - "$temp" <<'PY'
from pathlib import Path
import sys
import yaml
out = Path(sys.argv[1])
workflows = Path(".github/workflows")
job = yaml.safe_load((workflows / "macos-recovery.yml").read_text())["jobs"]["retry-macos-capacity"]
assert job["permissions"] == {"actions": "write", "checks": "read", "pull-requests": "read"}
assert len(job["steps"]) == 1 and "uses" not in job["steps"][0]
(out / "retry.sh").write_text(job["steps"][0]["run"])
gate = yaml.safe_load((workflows / "ci.yml").read_text())["jobs"]["qualification"]
step = next(s for s in gate["steps"] if "NATIVE" in s.get("env", {}))
assert "if" not in step
assert step["env"] == {"NATIVE": "${{ needs.macos.outputs.native }}", "BOOTSTRAP": "${{ needs.macos.outputs.bootstrap }}"}
(out / "qualify.sh").write_text(step["run"])
PY

NATIVE=success BOOTSTRAP=success bash "$temp/qualify.sh"
for outcome in '' failure skipped cancelled abandoned; do
  if NATIVE=success BOOTSTRAP="$outcome" bash "$temp/qualify.sh" >/dev/null ||
     NATIVE="$outcome" BOOTSTRAP=success bash "$temp/qualify.sh" >/dev/null; then
    echo "Incomplete qualification passed for '$outcome'" >&2
    exit 1
  fi
done

export GITHUB_REPOSITORY=example/lasa GITHUB_EVENT_PATH="$temp/event.json"
fixture='{"jobs":[
  {"name":"LASA verification gate","conclusion":"success","run_attempt":1},
  {"name":"LASA cross-platform qualification","conclusion":"failure","run_attempt":1},
  {"name":"macos / native","id":11,"conclusion":"cancelled","runner_id":0,"runner_name":"","steps":[],"run_attempt":1}
]}'
gh() {
  case "$*" in
    'api repos/example/lasa/pulls/73')
      jq "$pr_change" <<< '{"state":"open","base":{"ref":"main"},"head":{"repo":{"full_name":"example/lasa"},"sha":"abc"}}' ;;
    'api --paginate repos/example/lasa/actions/runs/42/jobs?filter=latest&per_page=100')
      jq "$change" <<< "$fixture" ;;
    'api repos/example/lasa/check-runs/11/annotations')
      if [[ "$manual" == true ]]; then
        echo '[{"message":"The operation was canceled."}]'
      else
        echo '[{"message":"The job was not acquired by Runner of type hosted even after multiple attempts"}]'
      fi ;;
    'api --method POST repos/example/lasa/actions/jobs/11/rerun') echo retry >> "$temp/posts" ;;
    *) echo "Unexpected request: $*" >&2; exit 1 ;;
  esac
}

check() {
  local change=$1 expected=${2:-} attempt=${3:-1} pr_change=${4:-.} manual=${5:-false} event=${6:-pull_request}
  printf '{"workflow_run":{"id":42,"run_attempt":%s,"event":"%s","head_sha":"abc","pull_requests":[{"number":73}]}}\n' \
    "$attempt" "$event" > "$GITHUB_EVENT_PATH"
  : > "$temp/posts"
  # shellcheck source=/dev/null
  (source "$temp/retry.sh")
  if [[ $(cat "$temp/posts") != "$expected" ]]; then
    echo "Unexpected retry decision for $*" >&2
    exit 1
  fi
}
check '.' retry
check '.' retry 1 'error("push must not read PRs")' false push
check '.jobs[1,2].run_attempt = 2' retry 2
check '.jobs[1,2].run_attempt = 3' '' 3
check '.jobs[1,2].run_attempt = 2'
check '.' '' 1 '.head.sha = "newer"'
check '.' '' 1 '.head.repo.full_name = "fork/lasa"'
check '.' '' 1 '.state = "closed"'
check '.' '' 1 '.' true
check '.jobs[2].runner_id = 7'
check '.jobs[2].steps = [{"name":"Build"}]'
check '.jobs[2].conclusion = "failure"'
check '.jobs[0].conclusion = "failure"'
check '.jobs[1].conclusion = "success"'
check '.jobs[2].name = "windows / native"'
check '.jobs += [{"name":"another","conclusion":"failure","run_attempt":1}]'
echo "PASS: macOS qualification and runner recovery"
