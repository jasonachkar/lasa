package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const maxChainTraversalDepth = 16

// EvaluatePolicy performs conservative, evidence-backed reasoning over live
// kernel rulesets (nftables and legacy IPv4/IPv6 iptables), separates
// persistent configuration from runtime enforcement, correlates listening
// sockets with live rules, and identifies semantic runtime-vs-persistent drift.
func EvaluatePolicy(netNS string, nft, legacyV4, legacyV6 Ruleset, persist PersistentConfig, sockets []domain.Socket, procs []domain.Process) PolicyAssessment {
	pa := PolicyAssessment{NetNS: netNS}

	if nft.Present {
		pa.Backends = append(pa.Backends, nft.Backend)
	}
	if legacyV4.Present {
		pa.Backends = append(pa.Backends, legacyV4.Backend)
	}
	if legacyV6.Present {
		pa.Backends = append(pa.Backends, legacyV6.Backend)
	}

	// Build active table lookup (skip dormant nftables tables!)
	dormant := map[string]bool{}
	for _, t := range nft.Tables {
		if t.Dormant {
			dormant[string(t.Family)+"|"+t.Name] = true
		}
	}

	pa.IPv4 = evaluateFamily("ipv4", nft, legacyV4, dormant)
	pa.IPv6 = evaluateFamily("ipv6", nft, legacyV6, dormant)

	pa.RuntimeKnown = pa.IPv4.RuntimeObserved || pa.IPv6.RuntimeObserved
	pa.RuntimeActive = pa.IPv4.ActiveFiltering || pa.IPv6.ActiveFiltering
	pa.DualStackDeny = pa.IPv4.Complete && pa.IPv4.DefaultInputDeny && !pa.IPv4.BroadAcceptOverride &&
		pa.IPv6.Complete && pa.IPv6.DefaultInputDeny && !pa.IPv6.BroadAcceptOverride

	// Correlate observed listening sockets with live kernel chains
	pa.Listeners = correlateListeners(nft, legacyV4, legacyV6, dormant, pa.IPv4, pa.IPv6, sockets, procs)

	// Detect runtime vs persistent configuration drift
	pa.Drift = detectDrift(pa.IPv4, pa.IPv6, persist)

	if netNS != "" {
		pa.Limitations = append(pa.Limitations, "Firewall assessment is scoped strictly to network namespace "+netNS+"; other container or host namespaces are not inspected.")
	}
	if nft.PermissionDenied || legacyV4.PermissionDenied || legacyV6.PermissionDenied {
		pa.Limitations = append(pa.Limitations, "Live kernel firewall ruleset inspection requires CAP_NET_ADMIN / root; configuration files alone cannot confirm runtime filtering.")
	}
	if nft.GenerationChanged {
		pa.Limitations = append(pa.Limitations, "Kernel nftables ruleset changed concurrently during dump; results are partial.")
	}
	if nft.Truncated || legacyV4.Truncated || legacyV6.Truncated {
		pa.Limitations = append(pa.Limitations, "Firewall ruleset exceeded bounded collection limits; policy reasoning is incomplete.")
	}

	return pa
}

func evaluateFamily(fam string, nft, legacy Ruleset, dormant map[string]bool) FamilyPosture {
	fp := FamilyPosture{Family: fam}

	// Determine whether kernel visibility for this IP family is complete:
	// - nftables must have completed (or be unsupported in kernel while legacy succeeded)
	// - legacy iptables for this family must have completed (either absent or fully dumped)
	nftOK := nft.Complete
	nftMissingKernel := nft.UnsupportedKernel && !nft.PermissionDenied
	legacyOK := legacy.Complete

	if nft.PermissionDenied || legacy.PermissionDenied {
		fp.RuntimeObserved = false
		fp.Complete = false
		fp.Reason = "insufficient privileges (CAP_NET_ADMIN required) to inspect live kernel firewall rules"
		return fp
	}
	if (!nftOK && !nftMissingKernel) || !legacyOK {
		fp.RuntimeObserved = nft.Present || legacy.Present
		fp.Complete = false
		fp.Reason = "partial or interrupted kernel firewall dump; cannot establish complete runtime policy"
		return fp
	}

	fp.RuntimeObserved = true
	fp.Complete = true

	// Collect all active filter base chains on HookInput applicable to this IP family
	var inputChains []Chain
	backends := []string{}
	addChain := func(c Chain, backend string) {
		if !c.IsBase || c.Hook != HookInput || (c.Type != "" && c.Type != "filter") {
			return
		}
		if fam == "ipv4" && c.Family != FamilyIP && c.Family != FamilyInet {
			return
		}
		if fam == "ipv6" && c.Family != FamilyIP6 && c.Family != FamilyInet {
			return
		}
		inputChains = append(inputChains, c)
		backends = appendUnique(backends, backend)
	}

	if nftOK {
		for _, c := range nft.Chains {
			if dormant[string(c.Family)+"|"+c.Table] {
				continue
			}
			addChain(c, nft.Backend)
		}
	}
	if legacyOK && legacy.Present {
		for _, c := range legacy.Chains {
			addChain(c, legacy.Backend)
		}
	}

	sort.Slice(inputChains, func(i, j int) bool {
		if inputChains[i].Priority != inputChains[j].Priority {
			return inputChains[i].Priority < inputChains[j].Priority
		}
		return inputChains[i].Table+inputChains[i].Name < inputChains[j].Table+inputChains[j].Name
	})

	fp.BaseInputChains = len(inputChains)
	if len(backends) > 0 {
		fp.Backend = strings.Join(backends, "+")
	} else {
		fp.Backend = "none"
	}

	if len(inputChains) == 0 {
		fp.ActiveFiltering = false
		fp.DefaultInputDeny = false
		fp.Reason = fmt.Sprintf("no live %s input filter base chains loaded in kernel", fam)
		return fp
	}

	// Build chain lookup for jump/goto traversal
	chainMap := map[string]Chain{}
	for _, c := range nft.Chains {
		chainMap[string(c.Family)+"|"+c.Table+"|"+c.Name] = c
	}
	for _, c := range legacy.Chains {
		chainMap[string(c.Family)+"|"+c.Table+"|"+c.Name] = c
	}

	// In Netfilter, a packet passes HookInput ONLY if EVERY base chain accepts it.
	// Thus, if ANY complete input filter base chain enforces default-deny (via
	// PolicyDrop or a terminal unconditional drop/reject rule) WITHOUT an earlier
	// broad unconditional accept rule overriding it, input is default-deny!
	// However, if a base chain has unsupported expressions BEFORE a drop, we
	// remain conservative and do NOT claim confirmed protection from that chain.
	anyActive := false
	anyConfirmedDeny := false
	anyBroadOverride := false

	for _, c := range inputChains {
		chainActive, chainDeny, broadOverride, unsup := inspectInputChain(c, chainMap, 0, map[string]bool{})
		fp.UnsupportedExprCount += unsup
		if chainActive {
			anyActive = true
		}
		if broadOverride {
			anyBroadOverride = true
		}
		if chainDeny && !broadOverride && unsup == 0 {
			anyConfirmedDeny = true
		}
	}

	fp.ActiveFiltering = anyActive || anyConfirmedDeny
	fp.BroadAcceptOverride = anyBroadOverride && !anyConfirmedDeny
	fp.DefaultInputDeny = anyConfirmedDeny
	if !anyConfirmedDeny && fp.UnsupportedExprCount > 0 {
		fp.Complete = false
		fp.Reason = fmt.Sprintf("live %s input chains contain %d unsupported expression(s) or bounded recursion; cannot claim complete policy equivalence", fam, fp.UnsupportedExprCount)
		return fp
	}

	switch {
	case fp.DefaultInputDeny:
		fp.Reason = fmt.Sprintf("live %s kernel input filter enforces default-deny (%s)", fam, fp.Backend)
	case fp.BroadAcceptOverride:
		fp.Reason = fmt.Sprintf("live %s default-drop chain is overridden by a broad unconditional accept rule (%s)", fam, fp.Backend)
	case fp.ActiveFiltering:
		fp.Reason = fmt.Sprintf("live %s filter chains exist (%s) but do not enforce default-deny inbound policy", fam, fp.Backend)
	default:
		fp.Reason = fmt.Sprintf("live %s base chains exist (%s) with default accept and no restrictive input rules", fam, fp.Backend)
	}
	return fp
}

func inspectInputChain(c Chain, chainMap map[string]Chain, depth int, visiting map[string]bool) (active, deny, broadAccept bool, unsup int) {
	if depth > maxChainTraversalDepth {
		return false, false, false, 1
	}
	key := string(c.Family) + "|" + c.Table + "|" + c.Name
	if visiting[key] {
		return false, false, false, 1
	}
	visiting[key] = true
	defer delete(visiting, key)

	hasRestrictiveRule := false
	sawUnconditionalDrop := false
	sawUnsupportedBeforeVerdict := false

	for _, r := range c.Rules {
		if r.HasUnsupportedExpr {
			unsup++
			sawUnsupportedBeforeVerdict = true
		}
		if r.Verdict == VerdictDrop || r.Verdict == VerdictReject {
			hasRestrictiveRule = true
			if len(r.Matches) == 0 && !r.HasUnsupportedExpr {
				sawUnconditionalDrop = true
				break
			}
		}
		if r.Verdict == VerdictAccept && !r.HasUnsupportedExpr {
			if isBroadUnconditionalAccept(r) {
				broadAccept = true
				break
			}
			// Scoped accept rule (e.g. loopback, ct established, specific port)
			hasRestrictiveRule = true
		}
		if (r.Verdict == VerdictJump || r.Verdict == VerdictGoto) && r.TargetChain != "" {
			if target, ok := chainMap[string(c.Family)+"|"+c.Table+"|"+r.TargetChain]; ok {
				sa, sd, sb, su := inspectInputChain(target, chainMap, depth+1, visiting)
				unsup += su
				if sa {
					hasRestrictiveRule = true
				}
				if sb && len(r.Matches) == 0 {
					broadAccept = true
					break
				}
				if sd && len(r.Matches) == 0 {
					sawUnconditionalDrop = true
					break
				}
			}
		}
	}

	effectiveDrop := (c.Policy == PolicyDrop || sawUnconditionalDrop) && !broadAccept
	if effectiveDrop && sawUnsupportedBeforeVerdict && c.Policy == PolicyDrop {
		// Conservative: if an unsupported expression appeared in an accept rule before policy drop,
		// we know the chain is active filtering, but cannot claim guaranteed default-deny for all traffic.
		return true, false, false, unsup
	}
	active = hasRestrictiveRule || c.Policy == PolicyDrop
	return active, effectiveDrop, broadAccept, unsup
}

// isBroadUnconditionalAccept returns true if a rule unconditionally accepts
// inbound non-loopback traffic (for example, `accept` with zero match conditions
// or matching only `iifname != lo`).
func isBroadUnconditionalAccept(r Rule) bool {
	if r.Verdict != VerdictAccept || r.HasUnsupportedExpr {
		return false
	}
	if len(r.Matches) == 0 {
		return true
	}
	// Only match is `iifname != lo` -> accepts all external interfaces!
	if len(r.Matches) == 1 && r.Matches[0].Kind == "iifname" && r.Matches[0].Invert && len(r.Matches[0].Values) == 1 && r.Matches[0].Values[0] == "lo" {
		return true
	}
	return false
}

func correlateListeners(nft, legacyV4, legacyV6 Ruleset, dormant map[string]bool, v4, v6 FamilyPosture, sockets []domain.Socket, procs []domain.Process) []ListenerExposure {
	procByID := make(map[string]domain.Process, len(procs))
	for _, p := range procs {
		procByID[p.ID] = p
	}
	chainMap := map[string]Chain{}
	for _, c := range nft.Chains {
		chainMap[string(c.Family)+"|"+c.Table+"|"+c.Name] = c
	}
	for _, c := range legacyV4.Chains {
		chainMap[string(c.Family)+"|"+c.Table+"|"+c.Name] = c
	}
	for _, c := range legacyV6.Chains {
		chainMap[string(c.Family)+"|"+c.Table+"|"+c.Name] = c
	}

	var out []ListenerExposure
	for _, s := range sockets {
		st := strings.ToLower(s.State)
		if (st != "listening" && st != "listen" && st != "bound") || s.Port == 0 {
			continue
		}
		proto := strings.ToLower(s.Protocol)
		switch {
		case strings.HasPrefix(proto, "tcp"):
			proto = "tcp"
		case strings.HasPrefix(proto, "udp"):
			proto = "udp"
		default:
			continue
		}
		fam := "ipv4"
		if strings.Contains(strings.ToLower(s.Family), "6") || strings.Contains(s.Address, ":") {
			fam = "ipv6"
		}
		pname := ""
		pid := 0
		if len(s.Owners) > 0 {
			if p, ok := procByID[s.Owners[0]]; ok {
				pname = p.Name
				pid = p.PID
			}
		}

		// Loopback-only listeners are always locally_bound
		if isLoopbackAddr(s.Address) {
			out = append(out, ListenerExposure{
				Protocol: proto, Family: fam, Address: s.Address, Port: s.Port,
				ProcessName: pname, PID: pid,
				Classification: "locally_bound",
				Reason:         "socket binds only to loopback interface",
			})
			continue
		}

		posture := v4
		if fam == "ipv6" {
			posture = v6
		}
		if !posture.RuntimeObserved || !posture.Complete {
			out = append(out, ListenerExposure{
				Protocol: proto, Family: fam, Address: s.Address, Port: s.Port,
				ProcessName: pname, PID: pid,
				Classification: "unknown",
				Reason:         posture.Reason,
			})
			continue
		}

		// Evaluate listener against all active input filter base chains for this family
		cls, reason := evaluateListenerAcrossChains(fam, proto, s.Address, s.Port, nft, legacyV4, legacyV6, dormant, chainMap)
		out = append(out, ListenerExposure{
			Protocol: proto, Family: fam, Address: s.Address, Port: s.Port,
			ProcessName: pname, PID: pid,
			Classification: cls,
			Reason:         reason,
		})
	}
	return out
}

func evaluateListenerAcrossChains(fam, proto, addr string, port uint16, nft, legacyV4, legacyV6 Ruleset, dormant map[string]bool, chainMap map[string]Chain) (string, string) {
	var chains []Chain
	collect := func(rs Ruleset, checkDormant bool) {
		for _, c := range rs.Chains {
			if !c.IsBase || c.Hook != HookInput || (c.Type != "" && c.Type != "filter") {
				continue
			}
			if checkDormant && dormant[string(c.Family)+"|"+c.Table] {
				continue
			}
			if fam == "ipv4" && c.Family != FamilyIP && c.Family != FamilyInet {
				continue
			}
			if fam == "ipv6" && c.Family != FamilyIP6 && c.Family != FamilyInet {
				continue
			}
			chains = append(chains, c)
		}
	}
	if nft.Complete {
		collect(nft, true)
	}
	if fam == "ipv4" && legacyV4.Complete && legacyV4.Present {
		collect(legacyV4, false)
	}
	if fam == "ipv6" && legacyV6.Complete && legacyV6.Present {
		collect(legacyV6, false)
	}
	if len(chains) == 0 {
		return "allowed_by_local_filter", fmt.Sprintf("no live %s input filter chains loaded", fam)
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].Priority < chains[j].Priority })

	anyConditional := false
	anyUnknown := false
	for _, c := range chains {
		res, why := evalChainForPort(c, fam, proto, port, chainMap, 0, map[string]bool{})
		switch res {
		case "blocked":
			// Any base chain dropping the packet blocks inbound access
			return "blocked_by_local_filter", why
		case "conditional":
			anyConditional = true
		case "unknown":
			anyUnknown = true
		}
	}
	if anyUnknown {
		return "unknown", "unsupported or dynamic firewall expression prevented conclusive port verdict"
	}
	if anyConditional {
		return "conditionally_reachable", fmt.Sprintf("live %s input filter allows %s/%d only under restricted source/interface conditions", fam, proto, port)
	}
	return "allowed_by_local_filter", fmt.Sprintf("live %s input filter permits inbound %s/%d", fam, proto, port)
}

func evalChainForPort(c Chain, fam, proto string, port uint16, chainMap map[string]Chain, depth int, visiting map[string]bool) (string, string) {
	if depth > maxChainTraversalDepth {
		return "unknown", "nested chain traversal depth exceeded"
	}
	key := string(c.Family) + "|" + c.Table + "|" + c.Name
	if visiting[key] {
		return "unknown", "chain jump cycle detected"
	}
	visiting[key] = true
	defer delete(visiting, key)

	for _, r := range c.Rules {
		if r.HasUnsupportedExpr {
			return "unknown", fmt.Sprintf("chain %s/%s contains unsupported expression (%s)", c.Table, c.Name, strings.Join(r.UnsupportedExprs, ","))
		}
		matchState := ruleMatchesPort(r, fam, proto, port)
		if matchState == "no" {
			continue
		}
		switch r.Verdict {
		case VerdictDrop, VerdictReject:
			if matchState == "yes" {
				return "blocked", fmt.Sprintf("dropped by rule in %s/%s", c.Table, c.Name)
			}
			// Conditional drop -> traffic not matching condition falls through
		case VerdictAccept:
			if matchState == "yes" {
				return "allowed", fmt.Sprintf("accepted by rule in %s/%s", c.Table, c.Name)
			}
			if matchState == "conditional" {
				return "conditional", fmt.Sprintf("conditionally accepted by rule in %s/%s", c.Table, c.Name)
			}
		case VerdictJump, VerdictGoto:
			if target, ok := chainMap[string(c.Family)+"|"+c.Table+"|"+r.TargetChain]; ok {
				sub, why := evalChainForPort(target, fam, proto, port, chainMap, depth+1, visiting)
				if sub == "blocked" || sub == "allowed" || sub == "conditional" || sub == "unknown" {
					if matchState == "conditional" && sub == "allowed" {
						return "conditional", why
					}
					if matchState == "yes" || r.Verdict == VerdictGoto {
						return sub, why
					}
				}
			}
		}
	}
	if c.Policy == PolicyDrop {
		return "blocked", fmt.Sprintf("blocked by default drop policy on %s/%s", c.Table, c.Name)
	}
	if c.Policy == PolicyAccept {
		return "allowed", fmt.Sprintf("permitted by default accept policy on %s/%s", c.Table, c.Name)
	}
	return "unknown", fmt.Sprintf("unknown policy on %s/%s", c.Table, c.Name)
}

// ruleMatchesPort conservatively checks if a rule matches a new inbound packet
// to (fam, proto, port). Returns "yes" (unconditional for this proto/port),
// "conditional" (matches proto/port but constrained by source IP, interface, or set),
// or "no" (definitely does not match new inbound packet to this port).
func ruleMatchesPort(r Rule, fam, proto string, port uint16) string {
	conditional := false
	for _, m := range r.Matches {
		switch m.Kind {
		case "ct_state":
			// established/related-only rules do NOT match new inbound connections
			allowsNew := false
			for _, v := range m.Values {
				if v == "new" {
					allowsNew = true
				}
			}
			if !allowsNew {
				return "no"
			}
		case "iifname":
			if !m.Invert && len(m.Values) == 1 && m.Values[0] == "lo" {
				return "no" // loopback-only accept does not expose external interfaces
			}
			if !(m.Invert && len(m.Values) == 1 && m.Values[0] == "lo") {
				conditional = true
			}
		case "l4proto":
			matched := false
			for _, v := range m.Values {
				if strings.EqualFold(v, proto) {
					matched = true
				}
			}
			if m.Invert {
				matched = !matched
			}
			if !matched {
				return "no"
			}
		case "dport":
			if m.Op == "in_set" {
				conditional = true
				continue
			}
			matched := false
			for _, v := range m.Values {
				if portMatchesSpec(port, m.Op, v) {
					matched = true
				}
			}
			if m.Invert {
				matched = !matched
			}
			if !matched {
				return "no"
			}
		case "src_addr", "dst_addr":
			if len(m.Values) == 1 && (m.Values[0] == "0.0.0.0/0" || m.Values[0] == "::/0") && !m.Invert {
				continue
			}
			conditional = true
		case "set_lookup", "sport", "oifname":
			conditional = true
		}
	}
	if conditional {
		return "conditional"
	}
	return "yes"
}

func portMatchesSpec(port uint16, op, val string) bool {
	if a, b, ok := strings.Cut(val, "-"); ok {
		lo, e1 := strconv.Atoi(a)
		hi, e2 := strconv.Atoi(b)
		return e1 == nil && e2 == nil && int(port) >= lo && int(port) <= hi
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return false
	}
	switch op {
	case "eq", "neq":
		return int(port) == n
	case "lt":
		return int(port) < n
	case "lte":
		return int(port) <= n
	case "gt":
		return int(port) > n
	case "gte":
		return int(port) >= n
	default:
		return int(port) == n
	}
}

func detectDrift(v4, v6 FamilyPosture, persist PersistentConfig) []DriftItem {
	var drift []DriftItem
	runtimeKnown := v4.RuntimeObserved && v4.Complete && v6.RuntimeObserved && v6.Complete

	persistEnabled := persist.UFWEnabled || persist.FirewalldPresent || persist.NftConfPresent || persist.IptV4SavedPresent || persist.IptV6SavedPresent
	persistDenyV4 := (persist.UFWEnabled && persist.UFWDefaultInputDeny) || persist.NftConfInputDrop || persist.IptV4SavedInputDrop
	persistDenyV6 := (persist.UFWEnabled && persist.UFWDefaultInputDeny) || persist.NftConfInputDrop || persist.IptV6SavedInputDrop

	if runtimeKnown {
		if persistEnabled && !v4.ActiveFiltering && !v6.ActiveFiltering {
			drift = append(drift, DriftItem{
				Code:   "CONFIG_ENABLED_RUNTIME_INACTIVE",
				Detail: fmt.Sprintf("persistent firewall config detected (%s) but no live IPv4/IPv6 input filter chains are active in kernel", strings.Join(persist.DetectedBackends, ",")),
			})
		}
		if !persistEnabled && (v4.ActiveFiltering || v6.ActiveFiltering) {
			drift = append(drift, DriftItem{
				Code:   "RUNTIME_ACTIVE_NO_PERSISTENT_CONFIG",
				Detail: "live kernel firewall filtering is active but no persistent configuration file was detected; rules may be lost on reboot",
			})
		}
		if persistDenyV4 && !v4.DefaultInputDeny {
			drift = append(drift, DriftItem{
				Code:   "RUNTIME_WEAKER_THAN_PERSISTENT_IPV4",
				Detail: "persistent configuration specifies IPv4 default-deny inbound policy, but live kernel IPv4 policy does not enforce default-deny",
			})
		}
		if persistDenyV6 && !v6.DefaultInputDeny {
			drift = append(drift, DriftItem{
				Code:   "RUNTIME_WEAKER_THAN_PERSISTENT_IPV6",
				Detail: "persistent configuration specifies IPv6 default-deny inbound policy, but live kernel IPv6 policy does not enforce default-deny",
			})
		}
		if v4.DefaultInputDeny != v6.DefaultInputDeny {
			drift = append(drift, DriftItem{
				Code:   "IPV4_IPV6_POLICY_ASYMMETRY",
				Detail: fmt.Sprintf("IPv4 default_input_deny=%t while IPv6 default_input_deny=%t", v4.DefaultInputDeny, v6.DefaultInputDeny),
			})
		}
	}
	return drift
}

func isLoopbackAddr(addr string) bool {
	if addr == "127.0.0.1" || addr == "::1" || strings.HasPrefix(addr, "127.") {
		return true
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.IsLoopback()
	}
	return false
}

func appendUnique(list []string, val string) []string {
	for _, s := range list {
		if s == val {
			return list
		}
	}
	return append(list, val)
}
