#!/usr/bin/env bash
# In-guest verification script executed inside a disposable WSL distribution.
# Never invokes Windows executables and never modifies host state outside the
# disposable test distribution.
set -euo pipefail

PHASE="${1:?usage: verify-in-wsl.sh <fresh|drift|hardened|no-automount> [wsl-version]}"
WSL_VER="${2:-2}"
BIN="${LASA_BIN:-/usr/local/bin/lasa}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

ctrl_status() {
  local json="$1" id="$2"
  python3 - "$json" "$id" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
cid = sys.argv[2]
for c in d.get("controls", []):
    if c.get("id") == cid:
        print(c.get("status", ""))
        sys.exit(0)
print("MISSING")
PY
}

baseline_info() {
  local json="$1"
  python3 - "$json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
a = d.get("assessment") or {}
print(f"{a.get('baseline','')}|{a.get('verdict','')}")
PY
}

assert_status() {
  local label="$1" got="$2" want="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL [$label]: got='$got' want='$want'" >&2
    exit 1
  fi
  echo "PASS [$label]: $got"
}

run_scan() {
  local out="$1"
  shift
  "$BIN" scan "$@" --format json --output "$out" >/dev/null || true
}

case "$PHASE" in
  fresh)
    run_scan "$TMPDIR/fresh.json" --profile deep --baseline auto
    INFO="$(baseline_info "$TMPDIR/fresh.json")"
    case "$INFO" in
      wsl\|FAIL*) echo "PASS [fresh.baseline]: $INFO" ;;
      *) echo "FAIL [fresh.baseline]: expected wsl|FAIL, got $INFO" >&2; exit 1 ;;
    esac
    assert_status "fresh.WSL-001" "$(ctrl_status "$TMPDIR/fresh.json" LASA-WSL-001)" "FAIL"
    assert_status "fresh.WSL-002" "$(ctrl_status "$TMPDIR/fresh.json" LASA-WSL-002)" "FAIL"
    assert_status "fresh.WSL-003" "$(ctrl_status "$TMPDIR/fresh.json" LASA-WSL-003)" "FAIL"
    if [ "$WSL_VER" = "2" ]; then
      assert_status "fresh.WSL-004" "$(ctrl_status "$TMPDIR/fresh.json" LASA-WSL-004)" "PASS"
    else
      assert_status "fresh.WSL-004" "$(ctrl_status "$TMPDIR/fresh.json" LASA-WSL-004)" "FAIL"
    fi
    # Verify --enforce-baseline exits non-zero (exit code 4) on failing baseline
    set +e
    "$BIN" scan --profile deep --baseline wsl --enforce-baseline --format json >/dev/null
    RC=$?
    set -e
    if [ "$RC" -eq 0 ]; then
      echo "FAIL [fresh.enforce_rc]: expected non-zero exit code under --enforce-baseline" >&2
      exit 1
    fi
    echo "PASS [fresh.enforce_rc]: exit=$RC"
    ;;

  drift)
    run_scan "$TMPDIR/drift.json" --profile deep --baseline wsl
    assert_status "drift.WSL-006" "$(ctrl_status "$TMPDIR/drift.json" LASA-WSL-006)" "FAIL"
    assert_status "drift.WSL-001" "$(ctrl_status "$TMPDIR/drift.json" LASA-WSL-001)" "FAIL"
    ;;

  hardened)
    run_scan "$TMPDIR/hardened.json" --profile deep --baseline wsl
    assert_status "hardened.WSL-001" "$(ctrl_status "$TMPDIR/hardened.json" LASA-WSL-001)" "PASS"
    assert_status "hardened.WSL-002" "$(ctrl_status "$TMPDIR/hardened.json" LASA-WSL-002)" "PASS"
    assert_status "hardened.WSL-003" "$(ctrl_status "$TMPDIR/hardened.json" LASA-WSL-003)" "PASS"
    assert_status "hardened.WSL-006" "$(ctrl_status "$TMPDIR/hardened.json" LASA-WSL-006)" "PASS"
    ;;

  no-automount)
    run_scan "$TMPDIR/noauto.json" --profile deep --baseline wsl
    assert_status "noauto.WSL-003" "$(ctrl_status "$TMPDIR/noauto.json" LASA-WSL-003)" "PASS"
    assert_status "noauto.WSL-006" "$(ctrl_status "$TMPDIR/noauto.json" LASA-WSL-006)" "PASS"
    ;;

  *)
    echo "error: unknown phase '$PHASE'" >&2
    exit 1
    ;;
esac
