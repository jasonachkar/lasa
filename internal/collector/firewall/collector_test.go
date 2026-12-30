//go:build linux

package firewall

import (
	"context"
	"encoding/binary"
	"io/fs"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

type memReader struct {
	files  map[string]string
	links  map[string]string
	denied map[string]bool
}

func (m memReader) Read(p string) ([]byte, error) {
	if m.denied != nil && m.denied[p] {
		return nil, os.ErrPermission
	}
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(p string) (string, error) {
	if v, ok := m.links[p]; ok {
		return v, nil
	}
	return "", fs.ErrNotExist
}
func (m memReader) Names(string, int) ([]string, bool, error) { return nil, false, fs.ErrNotExist }

type mockNFTDumper struct {
	rs Ruleset
}

func (m mockNFTDumper) DumpNFTables(context.Context) Ruleset { return m.rs }

type mockLegacyDumper struct {
	v4 Ruleset
	v6 Ruleset
}

func (m mockLegacyDumper) DumpLegacy(_ context.Context, _ linux.Reader, ipv6 bool) Ruleset {
	if ipv6 {
		return m.v6
	}
	return m.v4
}

func completeEmptyRuleset(backend string) Ruleset {
	return Ruleset{Backend: backend, Present: false, Complete: true}
}

func obsMap(b domain.Batch) map[string]domain.Observation {
	m := make(map[string]domain.Observation, len(b.Observations))
	for _, o := range b.Observations {
		m[o.Key] = o
	}
	return m
}

// Regression test: UFW ENABLED=yes, saved iptables rules, and running firewalld
// MUST NEVER prove active runtime filtering when live kernel inspection is denied or empty.
func TestConfigOnlyNeverProvesRuntimeActive(t *testing.T) {
	cfgRoot := memReader{
		files: map[string]string{
			"etc/ufw/ufw.conf":             "ENABLED=yes\n",
			"etc/default/ufw":              "DEFAULT_INPUT_POLICY=\"DROP\"\n",
			"etc/firewalld/firewalld.conf": "DefaultZone=drop\n",
			"etc/iptables/rules.v4":        "*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
		},
	}
	proc := memReader{links: map[string]string{"self/ns/net": "net:[4026531992]"}}
	procs := []domain.Process{{ID: "p1", PID: 50, Name: "firewalld"}}

	// Case 1: Unprivileged (CAP_NET_ADMIN missing) -> UNKNOWN, NEVER active=true!
	b1 := (Collector{
		Root:      cfgRoot,
		Proc:      proc,
		Processes: procs,
		HostID:    "h1",
		NFT:       mockNFTDumper{rs: Ruleset{Backend: "nftables", PermissionDenied: true}},
		Legacy: mockLegacyDumper{
			v4: Ruleset{Backend: "iptables-legacy", PermissionDenied: true},
			v6: Ruleset{Backend: "ip6tables-legacy", PermissionDenied: true},
		},
	}).Collect(context.Background())
	m1 := obsMap(b1)
	if m1["firewall.active"].State != domain.Unknown || m1["firewall.active"].ErrorCode != "PERMISSION_DENIED" {
		t.Fatalf("expected firewall.active=UNKNOWN(PERMISSION_DENIED) when unprivileged, got %+v", m1["firewall.active"])
	}
	if m1["firewall.default_input_deny"].State != domain.Unknown {
		t.Fatalf("expected firewall.default_input_deny=UNKNOWN when unprivileged, got %+v", m1["firewall.default_input_deny"])
	}
	if m1["firewall.persistent_configured"].Value != "true" {
		t.Fatalf("expected persistent_configured=true, got %+v", m1["firewall.persistent_configured"])
	}

	// Case 2: Privileged live dump returns EMPTY kernel ruleset while UFW ENABLED=yes on disk ->
	// firewall.active MUST be false AND drift MUST be detected!
	b2 := (Collector{
		Root:      cfgRoot,
		Proc:      proc,
		Processes: procs,
		HostID:    "h1",
		NFT:       mockNFTDumper{rs: completeEmptyRuleset("nftables")},
		Legacy: mockLegacyDumper{
			v4: completeEmptyRuleset("iptables-legacy"),
			v6: completeEmptyRuleset("ip6tables-legacy"),
		},
	}).Collect(context.Background())
	m2 := obsMap(b2)
	if m2["firewall.active"].State != domain.Observed || m2["firewall.active"].Value != "false" {
		t.Fatalf("expected firewall.active=false for empty kernel ruleset despite UFW ENABLED=yes, got %+v", m2["firewall.active"])
	}
	if m2["firewall.drift_count"].Value == "0" || m2["firewall.drift_count"].Value == "" {
		t.Fatalf("expected runtime vs persistent drift > 0, got %+v", m2["firewall.drift_count"])
	}
}

func TestUnreadableConfigNotCountedAsSuccessful(t *testing.T) {
	root := memReader{
		denied: map[string]bool{"etc/ufw/ufw.conf": true, "etc/nftables.conf": true},
	}
	b := (Collector{
		Root:   root,
		Proc:   memReader{links: map[string]string{"self/ns/net": "net:[1]"}},
		HostID: "h1",
		NFT:    mockNFTDumper{rs: completeEmptyRuleset("nftables")},
		Legacy: mockLegacyDumper{v4: completeEmptyRuleset("iptables-legacy"), v6: completeEmptyRuleset("ip6tables-legacy")},
	}).Collect(context.Background())
	if b.Coverage.Inconclusive < 2 {
		t.Fatalf("expected >=2 inconclusive config reads for EACCES, got coverage=%+v", b.Coverage)
	}
}

func TestDualStackPolicyBroadAcceptAsymmetryAndListenerCorrelation(t *testing.T) {
	// 1. Clean dual-stack inet default-drop with loopback + ssh (restricted to 10.0.0.0/8) + open https (443)
	inetDropRS := Ruleset{
		Backend:  "nftables",
		Present:  true,
		Complete: true,
		Tables:   []Table{{Family: FamilyInet, Name: "filter"}},
		Chains: []Chain{{
			Family:   FamilyInet,
			Table:    "filter",
			Name:     "input",
			IsBase:   true,
			Hook:     HookInput,
			Priority: 0,
			Policy:   PolicyDrop,
			Rules: []Rule{
				{Matches: []Match{{Kind: "iifname", Op: "eq", Values: []string{"lo"}}}, Verdict: VerdictAccept},
				{Matches: []Match{{Kind: "ct_state", Op: "bitmask", Values: []string{"established", "related"}}}, Verdict: VerdictAccept},
				{Matches: []Match{
					{Kind: "l4proto", Op: "eq", Values: []string{"tcp"}},
					{Kind: "dport", Op: "eq", Values: []string{"22"}},
					{Kind: "src_addr", Op: "eq", Values: []string{"10.0.0.0/8"}},
				}, Verdict: VerdictAccept},
				{Matches: []Match{
					{Kind: "l4proto", Op: "eq", Values: []string{"tcp"}},
					{Kind: "dport", Op: "eq", Values: []string{"443"}},
				}, Verdict: VerdictAccept},
			},
		}},
	}
	sockets := []domain.Socket{
		{ID: "s1", Protocol: "tcp", Address: "127.0.0.1", Port: 5432, State: "LISTEN", Owners: []string{"p1"}},
		{ID: "s2", Protocol: "tcp", Address: "0.0.0.0", Port: 22, State: "LISTEN", Owners: []string{"p2"}},
		{ID: "s3", Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "LISTEN", Owners: []string{"p3"}},
		{ID: "s4", Protocol: "tcp", Address: "0.0.0.0", Port: 6379, State: "LISTEN", Owners: []string{"p4"}},
	}
	procs := []domain.Process{
		{ID: "p1", PID: 10, Name: "postgres"},
		{ID: "p2", PID: 20, Name: "sshd"},
		{ID: "p3", PID: 30, Name: "nginx"},
		{ID: "p4", PID: 40, Name: "redis-server"},
	}
	pa := EvaluatePolicy("net:[1]", inetDropRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{NftConfPresent: true, NftConfInputDrop: true}, sockets, procs)
	if !pa.RuntimeActive || !pa.DualStackDeny {
		t.Fatalf("expected RuntimeActive=true DualStackDeny=true, got %+v", pa)
	}
	if len(pa.Drift) != 0 {
		t.Fatalf("expected 0 drift items, got %+v", pa.Drift)
	}
	byPort := map[uint16]string{}
	for _, l := range pa.Listeners {
		byPort[l.Port] = l.Classification
	}
	if byPort[5432] != "locally_bound" || byPort[22] != "conditionally_reachable" || byPort[443] != "allowed_by_local_filter" || byPort[6379] != "blocked_by_local_filter" {
		t.Fatalf("unexpected listener classifications: %+v", byPort)
	}

	// 2. Default-drop chain undermined by unconditional broad accept -> MUST NOT report default_input_deny=true!
	broadRS := Ruleset{
		Backend:  "nftables",
		Present:  true,
		Complete: true,
		Tables:   []Table{{Family: FamilyInet, Name: "filter"}},
		Chains: []Chain{{
			Family:   FamilyInet,
			Table:    "filter",
			Name:     "input",
			IsBase:   true,
			Hook:     HookInput,
			Priority: 0,
			Policy:   PolicyDrop,
			Rules: []Rule{
				{Verdict: VerdictAccept}, // unconditional broad accept!
			},
		}},
	}
	paBroad := EvaluatePolicy("net:[1]", broadRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, sockets, procs)
	if paBroad.DualStackDeny || !paBroad.IPv4.BroadAcceptOverride || !paBroad.IPv6.BroadAcceptOverride {
		t.Fatalf("expected BroadAcceptOverride=true and DualStackDeny=false, got %+v", paBroad)
	}

	// 3. IPv4-only drop with IPv6 unprotected -> IPv4=deny, IPv6=inactive, DualStackDeny=false + IPv4/IPv6 asymmetry drift
	v4OnlyRS := Ruleset{
		Backend:  "nftables",
		Present:  true,
		Complete: true,
		Tables:   []Table{{Family: FamilyIP, Name: "filter"}},
		Chains: []Chain{{
			Family: FamilyIP, Table: "filter", Name: "input", IsBase: true, Hook: HookInput, Priority: 0, Policy: PolicyDrop,
		}},
	}
	paV4 := EvaluatePolicy("net:[1]", v4OnlyRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, nil, nil)
	if !paV4.IPv4.DefaultInputDeny || paV4.IPv6.DefaultInputDeny || paV4.DualStackDeny {
		t.Fatalf("expected IPv4 deny / IPv6 open / DualStackDeny=false, got v4=%+v v6=%+v", paV4.IPv4, paV4.IPv6)
	}
	foundAsym := false
	for _, d := range paV4.Drift {
		if d.Code == "IPV4_IPV6_POLICY_ASYMMETRY" {
			foundAsym = true
		}
	}
	if !foundAsym {
		t.Fatalf("expected IPV4_IPV6_POLICY_ASYMMETRY drift, got %+v", paV4.Drift)
	}

	// 4. Nested jump chain cycle safety + unsupported expression -> conservative unknown/incomplete
	cyclicRS := Ruleset{
		Backend:  "nftables",
		Present:  true,
		Complete: true,
		Tables:   []Table{{Family: FamilyInet, Name: "filter"}},
		Chains: []Chain{
			{Family: FamilyInet, Table: "filter", Name: "input", IsBase: true, Hook: HookInput, Policy: PolicyDrop, Rules: []Rule{{Verdict: VerdictJump, TargetChain: "sub1"}}},
			{Family: FamilyInet, Table: "filter", Name: "sub1", Rules: []Rule{{Verdict: VerdictJump, TargetChain: "sub2"}, {HasUnsupportedExpr: true, UnsupportedExprs: []string{"osf"}}}},
			{Family: FamilyInet, Table: "filter", Name: "sub2", Rules: []Rule{{Verdict: VerdictJump, TargetChain: "sub1"}}},
		},
	}
	paCyc := EvaluatePolicy("net:[1]", cyclicRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, nil, nil)
	if paCyc.DualStackDeny || paCyc.IPv4.Complete {
		t.Fatalf("expected unsupported expression inside jump chain to mark posture incomplete/unknown, got %+v", paCyc.IPv4)
	}
}

func TestParseNFTNetlinkFrames(t *testing.T) {
	const nlaFNested uint16 = 1 << 15
	nla := func(typ uint16, payload []byte) []byte {
		l := 4 + len(payload)
		pad := (4 - (l % 4)) % 4
		buf := make([]byte, l+pad)
		binary.LittleEndian.PutUint16(buf[0:2], uint16(l))
		binary.LittleEndian.PutUint16(buf[2:4], typ)
		copy(buf[4:], payload)
		return buf
	}
	u32BE := func(v uint32) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, v)
		return b
	}
	hookNested := append(nla(nftaHookHooknum, u32BE(1)), nla(nftaHookPriority, u32BE(0))...)
	chainAttrs := append(nla(nftaChainTable, []byte("filter\x00")), nla(nftaChainName, []byte("input\x00"))...)
	chainAttrs = append(chainAttrs, nla(nftaChainHook|nlaFNested, hookNested)...)
	chainAttrs = append(chainAttrs, nla(nftaChainPolicy, u32BE(nfDrop))...)

	ch, ok := parseNFTChainMsg(nfProtoInet, chainAttrs)
	if !ok || ch.Table != "filter" || ch.Name != "input" || !ch.IsBase || ch.Hook != HookInput || ch.Policy != PolicyDrop {
		t.Fatalf("unexpected parsed nft chain: %+v (ok=%v)", ch, ok)
	}

	// Build an NFT_MSG_NEWRULE with payload(dport=22) + immediate(accept)
	dportData := nla(nftaDataValue, []byte{0, 22})
	cmpData := append(nla(nftaCmpOp, u32BE(0)), nla(nftaCmpData|nlaFNested, dportData)...)
	payloadData := append(nla(nftaPayloadBase, u32BE(2)), nla(nftaPayloadOffset, u32BE(2))...)
	payloadData = append(payloadData, nla(nftaPayloadLen, u32BE(2))...)
	immVerdict := nla(nftaDataVerdict|nlaFNested, nla(nftaVerdictCode, u32BE(nfAccept)))
	immData := nla(nftaImmediateData|nlaFNested, immVerdict)

	exprElem := func(name string, data []byte) []byte {
		inner := append(nla(nftaExprName, []byte(name+"\x00")), nla(nftaExprData|nlaFNested, data)...)
		return nla(nftaListElem|nlaFNested, inner)
	}
	exprList := append(exprElem("payload", payloadData), exprElem("cmp", cmpData)...)
	exprList = append(exprList, exprElem("immediate", immData)...)

	ruleAttrs := append(nla(nftaRuleTable, []byte("filter\x00")), nla(nftaRuleChain, []byte("input\x00"))...)
	ruleAttrs = append(ruleAttrs, nla(nftaRuleExpressions|nlaFNested, exprList)...)

	rule, rok := parseNFTRuleMsg(nfProtoInet, ruleAttrs)
	if !rok || rule.Verdict != VerdictAccept || len(rule.Matches) != 1 || rule.Matches[0].Kind != "dport" || rule.Matches[0].Values[0] != "22" {
		t.Fatalf("unexpected parsed nft rule: %+v (ok=%v)", rule, rok)
	}
}

func TestParseLegacyIPv4Entries(t *testing.T) {
	// Build a minimal 1-entry legacy ipt_entry representing the INPUT underflow rule with policy NF_DROP.
	// Entry layout (64-bit Linux): 112-byte ipt_entry + 40-byte xt_standard_target (verdict = xtVerdictDrop = -1).
	const entryHdr = iptEntryHdrSize
	const stdTarget = xtTargetHdrSize + 8
	const total = entryHdr + stdTarget
	buf := make([]byte, total)
	binary.LittleEndian.PutUint16(buf[88:90], entryHdr) // target_offset
	binary.LittleEndian.PutUint16(buf[90:92], total)    // next_offset
	binary.LittleEndian.PutUint16(buf[entryHdr:entryHdr+2], stdTarget)
	dropVerdict := xtVerdictDrop
	binary.LittleEndian.PutUint32(buf[entryHdr+xtTargetHdrSize:entryHdr+xtTargetHdrSize+4], uint32(dropVerdict))

	chains, _, truncated, err := parseLegacyEntries(FamilyIP, "filter", 1<<1, [nfInetNumHooks]uint32{}, [nfInetNumHooks]uint32{}, buf, false)
	if err != nil || truncated {
		t.Fatalf("parseLegacyEntries error=%v truncated=%v", err, truncated)
	}
	if len(chains) != 1 || chains[0].Hook != HookInput || chains[0].Policy != PolicyDrop {
		t.Fatalf("expected 1 input chain with policy drop, got %+v", chains)
	}
	if got := formatAddrWithMask([]byte{10, 0, 0, 0}, []byte{255, 0, 0, 0}); got != "10.0.0.0/8" {
		t.Fatalf("expected 10.0.0.0/8, got %q", got)
	}
}

func FuzzParseNFTNetlinkAttrs(f *testing.F) {
	f.Add([]byte{8, 0, 1, 0, 'f', 'i', 'l', 0})
	f.Add([]byte{4, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseNFTChainMsg(nfProtoInet, data)
		_, _ = parseNFTRuleMsg(nfProtoInet, data)
		_, _ = parseNFTTableMsg(nfProtoInet, data)
		_, _ = parseNFTSetMsg(nfProtoInet, data)
		_, _ = parseNetlinkFrames(data)
		_ = unix.AF_NETLINK
	})
}

func FuzzParseLegacyEntries(f *testing.F) {
	f.Add(make([]byte, 160))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _, _ = parseLegacyEntries(FamilyIP, "filter", 1<<1, [nfInetNumHooks]uint32{}, [nfInetNumHooks]uint32{}, data, false)
		_, _, _, _ = parseLegacyEntries(FamilyIP6, "filter", 1<<1, [nfInetNumHooks]uint32{}, [nfInetNumHooks]uint32{}, data, true)
	})
}

func TestFirewallNamespaceIsolationZeroCrossNamespaceFalseProtection(t *testing.T) {
	hostNS := "net:[4026531992]"
	ctrNS1 := "net:[4026532501]"
	ctrNS2 := "net:[4026532502]"

	restrictive := Ruleset{
		Backend: "nftables", Present: true, Complete: true,
		Tables: []Table{{Family: FamilyInet, Name: "filter"}},
		Chains: []Chain{{Family: FamilyInet, Table: "filter", Name: "input", IsBase: true, Hook: HookInput, Policy: PolicyDrop}},
	}
	open := completeEmptyRuleset("nftables")

	// Case 1: Restrictive host firewall, listener in unassessed container NS -> MUST be UNKNOWN, never blocked_by_local_filter!
	socks := []domain.Socket{
		{ID: "s-host", Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "listening", Namespace: hostNS, Owners: []string{"p-host"}},
		{ID: "s-ctr", Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "listening", Namespace: ctrNS1, Owners: []string{"p-ctr"}},
	}
	procs := []domain.Process{
		{ID: "p-host", PID: 10, Name: "nginx-host", Namespaces: map[string]string{"net": hostNS}},
		{ID: "p-ctr", PID: 20, Name: "nginx-ctr", Namespaces: map[string]string{"net": ctrNS1}},
	}
	pa := EvaluatePolicy(hostNS, restrictive, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, socks, procs)
	if pa.UnassessedNamespaceCount != 1 {
		t.Fatalf("expected 1 unassessed namespace listener, got %d", pa.UnassessedNamespaceCount)
	}
	byNS := map[string]string{}
	for _, l := range pa.Listeners {
		byNS[l.NetNS] = l.Classification
	}
	if byNS[hostNS] != "blocked_by_local_filter" || byNS[ctrNS1] != "unknown" {
		t.Fatalf("cross-namespace isolation violated: %+v", byNS)
	}

	// Case 2: Multi-NS evaluation with identical port 443 in two namespaces:
	// hostNS restrictive (blocked), ctrNS1 open (allowed), ctrNS2 unassessed (unknown)
	socksMulti := append(socks, domain.Socket{ID: "s-ctr2", Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "listening", Namespace: ctrNS2})
	paMulti := EvaluatePolicyMultiNS(hostNS, map[string]NamespaceRulesets{
		hostNS: {NetNS: hostNS, NFT: restrictive, LegacyV4: completeEmptyRuleset("iptables-legacy"), LegacyV6: completeEmptyRuleset("ip6tables-legacy")},
		ctrNS1: {NetNS: ctrNS1, NFT: open, LegacyV4: completeEmptyRuleset("iptables-legacy"), LegacyV6: completeEmptyRuleset("ip6tables-legacy")},
	}, PersistentConfig{}, socksMulti, procs)
	byNSMulti := map[string]string{}
	for _, l := range paMulti.Listeners {
		byNSMulti[l.NetNS] = l.Classification
	}
	if byNSMulti[hostNS] != "blocked_by_local_filter" || byNSMulti[ctrNS1] != "allowed_by_local_filter" || byNSMulti[ctrNS2] != "unknown" {
		t.Fatalf("unexpected multi-NS classifications: %+v", byNSMulti)
	}
}

func TestPortMatchesSpecAndCompletePolicySemantics(t *testing.T) {
	// Property check: eq and neq are exact complements for single ports and ranges.
	for _, spec := range []string{"22", "443", "8000-8100"} {
		for _, port := range []uint16{21, 22, 80, 443, 7999, 8000, 8050, 8100, 8101} {
			eq := portMatchesSpec(port, "eq", spec)
			neq := portMatchesSpec(port, "neq", spec)
			if eq == neq {
				t.Fatalf("eq/neq must be exact complements for port=%d spec=%q (eq=%v neq=%v)", port, spec, eq, neq)
			}
		}
	}
	if !portMatchesSpec(22, "lt", "1024") || portMatchesSpec(1024, "lt", "1024") {
		t.Fatal("lt semantics failed")
	}
	if !portMatchesSpec(1024, "lte", "1024") || !portMatchesSpec(1024, "gte", "1024") || portMatchesSpec(1024, "gt", "1024") {
		t.Fatal("lte/gte/gt semantics failed")
	}

	// Rule with dport neq 22 -> drop MUST block port 80 and allow port 22 under default-accept!
	rDropNot22 := Rule{
		Family:  FamilyInet,
		Table:   "filter",
		Matches: []Match{{Kind: "l4proto", Op: "eq", Values: []string{"tcp"}}, {Kind: "dport", Op: "neq", Values: []string{"22"}, Invert: true}},
		Verdict: VerdictDrop,
	}
	if got := ruleMatchesPort(rDropNot22, "ipv4", "tcp", 22, nil); got != "no" {
		t.Fatalf("expected dport neq 22 NOT to match port 22, got %s", got)
	}
	if got := ruleMatchesPort(rDropNot22, "ipv4", "tcp", 80, nil); got != "yes" {
		t.Fatalf("expected dport neq 22 to match port 80, got %s", got)
	}

	// Backend-scoped chain identity: nftables and legacy iptables chains with identical table/name MUST NOT collide!
	nftRS := Ruleset{
		Backend: "nftables", Present: true, Complete: true,
		Tables: []Table{{Family: FamilyIP, Name: "filter"}},
		Chains: []Chain{
			{Backend: "nftables", Family: FamilyIP, Table: "filter", Name: "INPUT", IsBase: true, Hook: HookInput, Policy: PolicyAccept, Rules: []Rule{{Verdict: VerdictJump, TargetChain: "shared_sub"}}},
			{Backend: "nftables", Family: FamilyIP, Table: "filter", Name: "shared_sub", Rules: []Rule{{Matches: []Match{{Kind: "dport", Op: "eq", Values: []string{"8080"}}}, Verdict: VerdictDrop}}},
		},
	}
	legRS := Ruleset{
		Backend: "iptables-legacy", Present: true, Complete: true,
		Chains: []Chain{
			{Backend: "iptables-legacy", Family: FamilyIP, Table: "filter", Name: "INPUT", IsBase: true, Hook: HookInput, Policy: PolicyAccept, Rules: []Rule{{Verdict: VerdictJump, TargetChain: "shared_sub"}}},
			{Backend: "iptables-legacy", Family: FamilyIP, Table: "filter", Name: "shared_sub", Rules: []Rule{{Matches: []Match{{Kind: "dport", Op: "eq", Values: []string{"9090"}}}, Verdict: VerdictDrop}}},
		},
	}
	socks := []domain.Socket{
		{ID: "s1", Protocol: "tcp", Address: "0.0.0.0", Port: 8080, State: "listening", Namespace: "net:[1]"},
		{ID: "s2", Protocol: "tcp", Address: "0.0.0.0", Port: 9090, State: "listening", Namespace: "net:[1]"},
		{ID: "s3", Protocol: "tcp", Address: "0.0.0.0", Port: 7070, State: "listening", Namespace: "net:[1]"},
	}
	pa := EvaluatePolicy("net:[1]", nftRS, legRS, completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, socks, nil)
	byPort := map[uint16]string{}
	for _, l := range pa.Listeners {
		byPort[l.Port] = l.Classification
	}
	if byPort[8080] != "blocked_by_local_filter" || byPort[9090] != "blocked_by_local_filter" || byPort[7070] != "allowed_by_local_filter" {
		t.Fatalf("backend-scoped chain identity failed: %+v", byPort)
	}

	// Static set resolution: tcp dport @web_ports accept (elements: 80, 443)
	setRS := Ruleset{
		Backend: "nftables", Present: true, Complete: true,
		Tables: []Table{{Family: FamilyInet, Name: "filter"}},
		Sets:   []Set{{Family: FamilyInet, Table: "filter", Name: "web_ports", Elements: []string{"80", "443"}}},
		Chains: []Chain{{
			Family: FamilyInet, Table: "filter", Name: "input", IsBase: true, Hook: HookInput, Policy: PolicyDrop,
			Rules: []Rule{{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "l4proto", Op: "eq", Values: []string{"tcp"}}, {Kind: "dport", Op: "in_set", Values: []string{"web_ports"}}}, Verdict: VerdictAccept}},
		}},
	}
	paSet := EvaluatePolicy("net:[1]", setRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, []domain.Socket{
		{ID: "w1", Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "listening", Namespace: "net:[1]"},
		{ID: "w2", Protocol: "tcp", Address: "0.0.0.0", Port: 5432, State: "listening", Namespace: "net:[1]"},
	}, nil)
	setPorts := map[uint16]string{}
	for _, l := range paSet.Listeners {
		setPorts[l.Port] = l.Classification
	}
	if setPorts[443] != "allowed_by_local_filter" || setPorts[5432] != "blocked_by_local_filter" {
		t.Fatalf("static set evaluation failed: %+v", setPorts)
	}
}

func TestPersistentFirewallInlineCommentsWhitespaceAndBPFPinTokens(t *testing.T) {
	if !parseUFWEnabled("ENABLED=yes # active\n") {
		t.Fatal("expected UFW ENABLED=yes with inline comment to be true")
	}
	if got := parseUFWDefaultInput("DEFAULT_INPUT_POLICY=\"DROP\" # default deny\n"); got != "DROP" {
		t.Fatalf("expected DROP, got %q", got)
	}
	if !parseSavedIPTablesInputDrop("*filter\n:INPUT\t DROP [0:0]\nCOMMIT\n") {
		t.Fatal("expected tab/space-separated :INPUT DROP in *filter to match")
	}
	if !parseSavedIPTablesInputDrop("-P  INPUT   REJECT # comment\n") {
		t.Fatal("expected multi-space -P INPUT REJECT to match")
	}
	if parseSavedIPTablesInputDrop("*mangle\n:INPUT DROP [0:0]\nCOMMIT\n") {
		t.Fatal("expected :INPUT DROP inside *mangle not to match filter input drop")
	}
	if isOpaqueBPFArtifact("batch_counters") || isOpaqueBPFArtifact("switch_map") || isOpaqueBPFArtifact("fetch_stats") {
		t.Fatal("expected benign names containing substring 'tc' not to trigger opaque BPF detection")
	}
	if !isOpaqueBPFArtifact("tc_ingress") || !isOpaqueBPFArtifact("cilium_lxc") || !isOpaqueBPFArtifact("xdp_filter") {
		t.Fatal("expected real BPF filter artifacts to trigger opaque BPF detection")
	}
}
