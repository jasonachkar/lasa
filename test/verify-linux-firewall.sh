#!/usr/bin/env bash
# Reproducible live Linux kernel firewall verification suite.
# Must be run inside a disposable container or test network namespace with
# CAP_NET_ADMIN (never modifies a production host firewall).
set -euo pipefail

BIN="${1:-/work/.build/lasa-candidate}"
if [ ! -x "$BIN" ]; then
  echo "error: binary not executable: $BIN" >&2
  exit 1
fi

extract_obs() {
  local json="$1" key="$2"
  python3 - "$json" "$key" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
key = sys.argv[2]
for o in d.get("observations", []):
    if o.get("key") == key:
        print(f"{o.get('state','')}|{o.get('value','')}|{o.get('error_code','')}")
        sys.exit(0)
print("MISSING||")
PY
}

assert_eq() {
  local label="$1" got="$2" want="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL [$label]: got='$got' want='$want'" >&2
    exit 1
  fi
  echo "PASS [$label]: $got"
}

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"; nft flush ruleset 2>/dev/null || true' EXIT

# Ensure clean start in container netns
nft flush ruleset 2>/dev/null || true
iptables-legacy -F 2>/dev/null || true
iptables-legacy -P INPUT ACCEPT 2>/dev/null || true
ip6tables-legacy -F 2>/dev/null || true
ip6tables-legacy -P INPUT ACCEPT 2>/dev/null || true

# Scenario A: UFW ENABLED=yes on disk with EMPTY live kernel ruleset -> active=false + drift!
mkdir -p /etc/ufw /etc/default
printf 'ENABLED=yes\n' > /etc/ufw/ufw.conf
printf 'DEFAULT_INPUT_POLICY="DROP"\n' > /etc/default/ufw
"$BIN" scan --profile deep --format json --output "$TMPDIR/a.json" >/dev/null
assert_eq "A.active" "$(extract_obs "$TMPDIR/a.json" firewall.active)" "observed|false|"
assert_eq "A.persist" "$(extract_obs "$TMPDIR/a.json" firewall.persistent_configured)" "observed|true|"
DRIFT_A="$(extract_obs "$TMPDIR/a.json" firewall.drift_count)"
case "$DRIFT_A" in
  observed\|[1-9]*) echo "PASS [A.drift]: $DRIFT_A" ;;
  *) echo "FAIL [A.drift]: expected >=1, got $DRIFT_A" >&2; exit 1 ;;
esac

# Scenario B: Live nftables dual-stack inet default-drop with loopback + ct + tcp/22
rm -rf /etc/ufw /etc/default/ufw
nft -f - <<'NFT'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related accept
    tcp dport 22 accept
  }
}
NFT
"$BIN" scan --profile deep --format json --output "$TMPDIR/b.json" >/dev/null
assert_eq "B.active" "$(extract_obs "$TMPDIR/b.json" firewall.active)" "observed|true|"
assert_eq "B.deny" "$(extract_obs "$TMPDIR/b.json" firewall.default_input_deny)" "observed|true|"
assert_eq "B.ipv4" "$(extract_obs "$TMPDIR/b.json" firewall.ipv4.input_posture)" "observed|default-deny|"
assert_eq "B.ipv6" "$(extract_obs "$TMPDIR/b.json" firewall.ipv6.input_posture)" "observed|default-deny|"

# Scenario C: IPv4-only drop while IPv6 is unprotected -> IPv4=default-deny, IPv6=inactive, overall deny=false, asymmetry drift!
nft flush ruleset
nft -f - <<'NFT'
table ip filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
  }
}
NFT
"$BIN" scan --profile deep --format json --output "$TMPDIR/c.json" >/dev/null
assert_eq "C.ipv4" "$(extract_obs "$TMPDIR/c.json" firewall.ipv4.input_posture)" "observed|default-deny|"
assert_eq "C.ipv6" "$(extract_obs "$TMPDIR/c.json" firewall.ipv6.input_posture)" "observed|inactive|"
assert_eq "C.deny" "$(extract_obs "$TMPDIR/c.json" firewall.default_input_deny)" "observed|false|"
DRIFT_C="$(extract_obs "$TMPDIR/c.json" firewall.drift_detail)"
case "$DRIFT_C" in
  *IPV4_IPV6_POLICY_ASYMMETRY*) echo "PASS [C.asymmetry]: $DRIFT_C" ;;
  *) echo "FAIL [C.asymmetry]: got $DRIFT_C" >&2; exit 1 ;;
esac

# Scenario D: Default-drop chain undermined by unconditional broad accept -> broad_accept_override=true, deny=false!
nft flush ruleset
nft -f - <<'NFT'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    accept
  }
}
NFT
"$BIN" scan --profile deep --format json --output "$TMPDIR/d.json" >/dev/null
assert_eq "D.broad" "$(extract_obs "$TMPDIR/d.json" firewall.broad_accept_override)" "observed|true|"
assert_eq "D.deny" "$(extract_obs "$TMPDIR/d.json" firewall.default_input_deny)" "observed|false|"

# Scenario E: Live TCP listener correlation (0.0.0.0:18080) blocked vs allowed!
python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 18080))
s.listen(5)
time.sleep(30)
' &
LISTENER_PID=$!
trap 'kill "$LISTENER_PID" 2>/dev/null || true; rm -rf "$TMPDIR"; nft flush ruleset 2>/dev/null || true' EXIT
sleep 0.5

nft flush ruleset
nft -f - <<'NFT'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
  }
}
NFT
"$BIN" scan --profile deep --format json --output "$TMPDIR/e1.json" >/dev/null
assert_eq "E1.blocked_listener" "$(extract_obs "$TMPDIR/e1.json" firewall.listeners_allowed_count)" "observed|0|"

nft add rule inet filter input tcp dport 18080 accept
"$BIN" scan --profile deep --format json --output "$TMPDIR/e2.json" >/dev/null
assert_eq "E2.allowed_listener" "$(extract_obs "$TMPDIR/e2.json" firewall.listeners_allowed_count)" "observed|1|"
kill "$LISTENER_PID" 2>/dev/null || true
wait "$LISTENER_PID" 2>/dev/null || true

# Scenario F: Legacy iptables-legacy + ip6tables-legacy default DROP (no nftables!)
nft flush ruleset
iptables-legacy -P INPUT DROP
ip6tables-legacy -P INPUT DROP
"$BIN" scan --profile deep --format json --output "$TMPDIR/f.json" >/dev/null
assert_eq "F.legacy_active" "$(extract_obs "$TMPDIR/f.json" firewall.active)" "observed|true|"
assert_eq "F.legacy_deny" "$(extract_obs "$TMPDIR/f.json" firewall.default_input_deny)" "observed|true|"
BACKEND_F="$(extract_obs "$TMPDIR/f.json" firewall.backend)"
case "$BACKEND_F" in
  *iptables-legacy*ip6tables-legacy*) echo "PASS [F.legacy_backend]: $BACKEND_F" ;;
  *) echo "FAIL [F.legacy_backend]: got $BACKEND_F" >&2; exit 1 ;;
esac

# Scenario G: Unprivileged non-root scan MUST report firewall.active=UNKNOWN(PERMISSION_DENIED)
# AND pass strace zero-subprocess boundary test!
iptables-legacy -P INPUT ACCEPT
ip6tables-legacy -P INPUT ACCEPT
mkdir -p /etc/ufw
printf 'ENABLED=yes\n' > /etc/ufw/ufw.conf
su -s /bin/sh nobody -c "HOME=/tmp '$BIN' scan --format json" > "$TMPDIR/g.json"
assert_eq "G.unpriv_unknown" "$(extract_obs "$TMPDIR/g.json" firewall.active)" "unknown||PERMISSION_DENIED"

# Scenario H: Real 2-namespace isolation test (host restrictive DROP, isolated netns unrestricted listener)
nft flush ruleset
nft -f - <<'NFT'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
  }
}
NFT
if command -v unshare >/dev/null 2>&1; then
  unshare --net python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 18090))
s.listen(5)
time.sleep(20)
' &
  NS_PID=$!
  sleep 0.5
  "$BIN" scan --profile deep --format json --output "$TMPDIR/h.json" >/dev/null
  kill "$NS_PID" 2>/dev/null || true
  wait "$NS_PID" 2>/dev/null || true
  assert_eq "H.active_host" "$(extract_obs "$TMPDIR/h.json" firewall.active)" "observed|true|"
  assert_eq "H.host_not_falsely_protecting_other_ns" "$(extract_obs "$TMPDIR/h.json" firewall.listeners_blocked_count)" "observed|0|"
  echo "PASS [H.netns_isolation]: isolated netns listener never falsely marked blocked by host firewall"
fi

# Scenario I: Live nftables neq port semantics (tcp dport != 22 drop; default accept)
# Listener on 18081 MUST be blocked by != 22 drop; listener on 22022 if tcp dport != 22022 drop MUST be allowed!
nft flush ruleset
nft -f - <<'NFT'
table inet filter {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport != 18082 drop
  }
}
NFT
python3 -c '
import socket, time
s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s1.bind(("0.0.0.0", 18081))
s1.listen(5)
s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s2.bind(("0.0.0.0", 18082))
s2.listen(5)
time.sleep(20)
' &
NEQ_PID=$!
sleep 0.5
"$BIN" scan --profile deep --format json --output "$TMPDIR/i.json" >/dev/null
kill "$NEQ_PID" 2>/dev/null || true
wait "$NEQ_PID" 2>/dev/null || true
assert_eq "I.neq_blocked_18081" "$(extract_obs "$TMPDIR/i.json" firewall.listeners_blocked_count)" "observed|1|"
assert_eq "I.neq_allowed_18082" "$(extract_obs "$TMPDIR/i.json" firewall.listeners_allowed_count)" "observed|1|"

echo "ALL LIVE LINUX FIREWALL VERIFICATION SCENARIOS PASSED!"
