//go:build linux

package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// Collector inspects live Linux kernel firewall state (native Netlink nftables
// and read-only legacy iptables/ip6tables getsockopt), parses persistent firewall
// configuration separately, correlates listening sockets, and reports semantic drift.
type Collector struct {
	Root      linux.Reader
	Proc      linux.Reader
	Processes []domain.Process
	Sockets   []domain.Socket
	NFT       NFTDumper            // defaults to KernelNFTDumper
	Legacy    LegacyIPTablesDumper // defaults to KernelLegacyDumper
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:                 "firewall",
		Version:            "2",
		Features:           []string{"netlink-nftables", "legacy-iptables", "ipv4-ipv6-policy", "persistent-drift", "listener-correlation"},
		OptionalPrivileges: []string{"CAP_NET_ADMIN / root for live Netlink nftables and legacy iptables kernel ruleset dumps"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("firewall", "read-only live Netlink nftables, legacy iptables/ip6tables, IPv4/IPv6 policy reasoning, and persistent drift")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "firewall", state, at))
	}
	factErr := func(key, value, source, errCode string) {
		o := domain.Fact(c.HostID, key, value, source, "firewall", domain.Unknown, at)
		o.ErrorCode = errCode
		b.Observations = append(b.Observations, o)
	}

	// 0. Identify exact network namespace being assessed
	netNS := ""
	if c.Proc != nil {
		if ns, err := c.Proc.Readlink(strconv.Itoa(os.Getpid()) + "/ns/net"); err == nil {
			netNS = ns
			fact("firewall.netns", netNS, "/proc/self/ns/net", domain.Observed)
		} else if ns2, err2 := c.Proc.Readlink("self/ns/net"); err2 == nil {
			netNS = ns2
			fact("firewall.netns", netNS, "/proc/self/ns/net", domain.Observed)
		}
	}

	// 1. Live kernel nftables inspection (strictly read-only Netlink GET*)
	nftDumper := c.NFT
	if nftDumper == nil {
		nftDumper = KernelNFTDumper{Timeout: 3 * time.Second}
	}
	b.Coverage.Attempted++
	nftRS := nftDumper.DumpNFTables(ctx)
	nftRS.NetNS = netNS
	switch {
	case nftRS.Complete:
		b.Coverage.Successful++
	case nftRS.UnsupportedKernel && !nftRS.PermissionDenied:
		b.Coverage.Unsupported++
		b.Diagnostics = append(b.Diagnostics, diagnostics.Expected(
			diagnostics.CodeNotSupported, "firewall", "netlink_nftables", "NETLINK_NETFILTER",
			"nftables netlink subsystem is not supported by this kernel",
			"Live nftables rules cannot be read; legacy iptables inspection still applies.",
			"No action required if this kernel uses legacy netfilter.",
		))
	default:
		b.Coverage.Inconclusive++
		b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
			Code:        errCodeForRuleset(nftRS),
			Component:   "firewall",
			Operation:   "dump_nftables",
			Target:      "NETLINK_NETFILTER",
			Cause:       nftRS.Error,
			Impact:      "Live kernel nftables filtering posture could not be completely established.",
			Remediation: "Run with CAP_NET_ADMIN / root privileges (--profile deep) for complete live firewall inspection.",
			Recoverable: true,
		})
	}

	// 2. Live kernel legacy iptables (IPv4) & ip6tables (IPv6) inspection
	legacyDumper := c.Legacy
	if legacyDumper == nil {
		legacyDumper = KernelLegacyDumper{}
	}
	var legV4, legV6 Ruleset
	if c.Proc != nil {
		b.Coverage.Attempted++
		legV4 = legacyDumper.DumpLegacy(ctx, c.Proc, false)
		legV4.NetNS = netNS
		if legV4.Complete {
			b.Coverage.Successful++
		} else {
			b.Coverage.Inconclusive++
			b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
				Code:        errCodeForRuleset(legV4),
				Component:   "firewall",
				Operation:   "dump_legacy_iptables",
				Target:      "/proc/net/ip_tables_names",
				Cause:       legV4.Error,
				Impact:      "Legacy IPv4 iptables rules are present in kernel but could not be completely inspected.",
				Remediation: "Run with root / CAP_NET_ADMIN privileges (--profile deep) to inspect legacy iptables tables.",
				Recoverable: true,
			})
		}

		b.Coverage.Attempted++
		legV6 = legacyDumper.DumpLegacy(ctx, c.Proc, true)
		legV6.NetNS = netNS
		if legV6.Complete {
			b.Coverage.Successful++
		} else {
			b.Coverage.Inconclusive++
			b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
				Code:        errCodeForRuleset(legV6),
				Component:   "firewall",
				Operation:   "dump_legacy_ip6tables",
				Target:      "/proc/net/ip6_tables_names",
				Cause:       legV6.Error,
				Impact:      "Legacy IPv6 ip6tables rules are present in kernel but could not be completely inspected.",
				Remediation: "Run with root / CAP_NET_ADMIN privileges (--profile deep) to inspect legacy ip6tables tables.",
				Recoverable: true,
			})
		}
	} else {
		legV4.Complete = false
		legV6.Complete = false
	}

	// 3. Persistent configuration inspection (STRICTLY separated from live runtime state!)
	persist := c.collectPersistentConfig(&b)
	persistActive := persist.UFWEnabled || persist.FirewalldPresent || persist.NftConfPresent || persist.IptV4SavedPresent || persist.IptV6SavedPresent
	fact("firewall.persistent_configured", strconv.FormatBool(persistActive), "/etc", domain.Observed)
	if len(persist.DetectedBackends) > 0 {
		fact("firewall.persistent_backends", strings.Join(persist.DetectedBackends, ","), "/etc", domain.Observed)
	}
	persistDeny := (persist.UFWEnabled && persist.UFWDefaultInputDeny) || persist.NftConfInputDrop || persist.IptV4SavedInputDrop
	fact("firewall.persistent_input_deny", strconv.FormatBool(persistDeny), "/etc", domain.Observed)

	// 4. Conservative IPv4 & IPv6 runtime policy reasoning, listener correlation, and drift detection
	pa := EvaluatePolicy(netNS, nftRS, legV4, legV6, persist, c.Sockets, c.Processes)

	backendLabel := "none"
	if len(pa.Backends) > 0 {
		backendLabel = strings.Join(pa.Backends, "+")
	}

	postureLabel := func(fp FamilyPosture) string {
		if !fp.RuntimeObserved || !fp.Complete {
			return "unknown"
		}
		if fp.BroadAcceptOverride {
			return "broad-accept-override"
		}
		if fp.DefaultInputDeny {
			return "default-deny"
		}
		if fp.ActiveFiltering {
			return "default-accept"
		}
		return "inactive"
	}

	// Emit per-family IPv4 observations
	if pa.IPv4.RuntimeObserved && pa.IPv4.Complete {
		fact("firewall.ipv4.active", strconv.FormatBool(pa.IPv4.ActiveFiltering), "kernel:"+pa.IPv4.Backend, domain.Observed)
		fact("firewall.ipv4.default_input_deny", strconv.FormatBool(pa.IPv4.DefaultInputDeny), "kernel:"+pa.IPv4.Backend, domain.Observed)
		fact("firewall.ipv4.broad_accept", strconv.FormatBool(pa.IPv4.BroadAcceptOverride), "kernel:"+pa.IPv4.Backend, domain.Observed)
		fact("firewall.ipv4.input_posture", postureLabel(pa.IPv4), "kernel:"+pa.IPv4.Backend, domain.Observed)
	} else {
		code := "INCOMPLETE"
		if nftRS.PermissionDenied || legV4.PermissionDenied {
			code = "PERMISSION_DENIED"
		}
		factErr("firewall.ipv4.active", "", "kernel:netfilter", code)
		factErr("firewall.ipv4.default_input_deny", "", "kernel:netfilter", code)
		factErr("firewall.ipv4.input_posture", "unknown", "kernel:netfilter", code)
	}

	// Emit per-family IPv6 observations
	if pa.IPv6.RuntimeObserved && pa.IPv6.Complete {
		fact("firewall.ipv6.active", strconv.FormatBool(pa.IPv6.ActiveFiltering), "kernel:"+pa.IPv6.Backend, domain.Observed)
		fact("firewall.ipv6.default_input_deny", strconv.FormatBool(pa.IPv6.DefaultInputDeny), "kernel:"+pa.IPv6.Backend, domain.Observed)
		fact("firewall.ipv6.broad_accept", strconv.FormatBool(pa.IPv6.BroadAcceptOverride), "kernel:"+pa.IPv6.Backend, domain.Observed)
		fact("firewall.ipv6.input_posture", postureLabel(pa.IPv6), "kernel:"+pa.IPv6.Backend, domain.Observed)
	} else {
		code := "INCOMPLETE"
		if nftRS.PermissionDenied || legV6.PermissionDenied {
			code = "PERMISSION_DENIED"
		}
		factErr("firewall.ipv6.active", "", "kernel:netfilter", code)
		factErr("firewall.ipv6.default_input_deny", "", "kernel:netfilter", code)
		factErr("firewall.ipv6.input_posture", "unknown", "kernel:netfilter", code)
	}

	// Emit overall runtime firewall facts:
	// CRITICAL: configuration files NEVER produce firewall.active=true!
	// Both IPv4 and IPv6 kernel visibility must be complete to assert active/default_input_deny cleanly.
	bothComplete := pa.IPv4.RuntimeObserved && pa.IPv4.Complete && pa.IPv6.RuntimeObserved && pa.IPv6.Complete
	if bothComplete {
		fact("firewall.runtime_complete", "true", "kernel:"+backendLabel, domain.Observed)
		fact("firewall.active", strconv.FormatBool(pa.RuntimeActive), "kernel:"+backendLabel, domain.Observed)
		fact("firewall.backend", backendLabel, "kernel:"+backendLabel, domain.Observed)
		fact("firewall.default_input_deny", strconv.FormatBool(pa.DualStackDeny), "kernel:"+backendLabel, domain.Observed)
		fact("firewall.broad_accept_override", strconv.FormatBool(pa.IPv4.BroadAcceptOverride || pa.IPv6.BroadAcceptOverride), "kernel:"+backendLabel, domain.Observed)
	} else {
		code := "INCOMPLETE"
		if nftRS.PermissionDenied || legV4.PermissionDenied || legV6.PermissionDenied {
			code = "PERMISSION_DENIED"
		}
		fact("firewall.runtime_complete", "false", "kernel:netfilter", domain.Observed)
		factErr("firewall.active", "", "kernel:netfilter", code)
		factErr("firewall.backend", "unknown", "kernel:netfilter", code)
		factErr("firewall.default_input_deny", "", "kernel:netfilter", code)
	}

	// Emit runtime vs persistent drift facts
	if bothComplete {
		fact("firewall.drift_count", strconv.Itoa(len(pa.Drift)), "kernel+config", domain.Observed)
		if len(pa.Drift) > 0 {
			var parts []string
			for _, d := range pa.Drift {
				parts = append(parts, d.Code+": "+d.Detail)
			}
			fact("firewall.drift_detail", strings.Join(parts, "; "), "kernel+config", domain.Observed)
		}
	} else {
		factErr("firewall.drift_count", "", "kernel+config", "INCOMPLETE")
	}

	// Detect pinned BPF/XDP/TC/cgroup filtering artifacts (read-only) so opaque BPF
	// network filters are surfaced instead of claiming complete policy equivalence.
	if c.Root != nil {
		if names, _, err := c.Root.Names("sys/fs/bpf", 32); err == nil && len(names) > 0 {
			for _, n := range names {
				if isOpaqueBPFArtifact(n) {
					pa.OpaqueBPFPresent = true
					pa.OpaqueBPFDetails = append(pa.OpaqueBPFDetails, "/sys/fs/bpf/"+n)
				}
			}
		}
	}
	fact("firewall.opaque_bpf_detected", strconv.FormatBool(pa.OpaqueBPFPresent), "/sys/fs/bpf", domain.Observed)
	if len(pa.OpaqueBPFDetails) > 0 {
		fact("firewall.opaque_bpf_detail", strings.Join(pa.OpaqueBPFDetails[:min(8, len(pa.OpaqueBPFDetails))], ","), "/sys/fs/bpf", domain.Observed)
	}
	fact("firewall.listeners_unassessed_ns_count", strconv.Itoa(pa.UnassessedNamespaceCount), "kernel:netfilter", domain.Observed)

	// Emit listener correlation facts
	var allowedListeners []string
	var blockedListeners []string
	var unknownListeners []string
	for _, l := range pa.Listeners {
		nsTag := ""
		if l.NetNS != "" {
			nsTag = "@" + l.NetNS
		}
		tag := fmt.Sprintf("%s/%d(%s:%s%s)", l.Protocol, l.Port, l.Family, l.ProcessName, nsTag)
		switch l.Classification {
		case "allowed_by_local_filter":
			allowedListeners = append(allowedListeners, tag)
		case "blocked_by_local_filter":
			blockedListeners = append(blockedListeners, tag)
		case "unknown":
			unknownListeners = append(unknownListeners, tag)
		}
	}
	if bothComplete {
		fact("firewall.listeners_allowed_count", strconv.Itoa(len(allowedListeners)), "kernel:netfilter", domain.Observed)
		fact("firewall.listeners_blocked_count", strconv.Itoa(len(blockedListeners)), "kernel:netfilter", domain.Observed)
		if len(allowedListeners) > 0 {
			fact("firewall.listeners_allowed_detail", strings.Join(allowedListeners[:min(12, len(allowedListeners))], ", "), "kernel:netfilter", domain.Observed)
		}
	} else if len(unknownListeners) > 0 {
		factErr("firewall.listeners_allowed_count", "", "kernel:netfilter", "INCOMPLETE")
		factErr("firewall.listeners_blocked_count", "", "kernel:netfilter", "INCOMPLETE")
	}

	return b
}

func (c Collector) collectPersistentConfig(b *domain.Batch) PersistentConfig {
	var p PersistentConfig
	if c.Root == nil {
		return p
	}
	readOpt := func(rel string) ([]byte, bool, bool) {
		b.Coverage.Attempted++
		raw, err := c.Root.Read(rel)
		if err == nil {
			b.Coverage.Successful++
			return raw, true, false
		}
		if errors.Is(err, os.ErrNotExist) {
			b.Coverage.Successful++
			return nil, false, false
		}
		// Permission denied or I/O error MUST NOT be counted as Successful!
		b.Coverage.Inconclusive++
		p.ReadErrors = append(p.ReadErrors, "/"+rel+": "+err.Error())
		b.Diagnostics = append(b.Diagnostics, diagnostics.New("firewall", "read_config", "/"+rel, err))
		return nil, false, true
	}

	// 1. UFW persistent configuration
	if raw, exists, unreadable := readOpt("etc/ufw/ufw.conf"); exists {
		p.UFWPresent = true
		p.DetectedBackends = append(p.DetectedBackends, "ufw")
		p.UFWEnabled = parseUFWEnabled(string(raw))
		if defRaw, defExists, defUnreadable := readOpt("etc/default/ufw"); defExists {
			if pol := parseUFWDefaultInput(string(defRaw)); pol != "" {
				p.UFWPolicyKnown = true
				p.UFWDefaultInputDeny = pol == "DROP" || pol == "REJECT"
			}
		} else if defUnreadable {
			p.UFWUnreadable = true
		}
	} else if unreadable {
		p.UFWUnreadable = true
	}

	// 2. firewalld persistent config & process presence
	if raw, exists, unreadable := readOpt("etc/firewalld/firewalld.conf"); exists {
		p.FirewalldPresent = true
		p.DetectedBackends = append(p.DetectedBackends, "firewalld")
		for _, line := range strings.Split(string(raw), "\n") {
			s := stripFWInlineComment(line)
			if s == "" {
				continue
			}
			k, v, ok := strings.Cut(s, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "DefaultZone") {
				p.FirewalldDefaultZone = strings.TrimSpace(v)
			}
		}
		for _, proc := range c.Processes {
			if proc.Name == "firewalld" || strings.HasSuffix(proc.Executable, "/firewalld") {
				p.FirewalldRunning = true
				break
			}
		}
	} else if unreadable {
		p.FirewalldUnreadable = true
	}

	// 3. /etc/nftables.conf persistent config
	if raw, exists, unreadable := readOpt("etc/nftables.conf"); exists {
		p.NftConfPresent = true
		p.DetectedBackends = append(p.DetectedBackends, "nftables.conf")
		p.NftConfInputDrop = parseNftConfInputDrop(string(raw))
	} else if unreadable {
		p.NftConfUnreadable = true
	}

	// 4. Saved IPv4 iptables configs
	for _, rel := range []string{"etc/iptables/rules.v4", "etc/sysconfig/iptables"} {
		if raw, exists, unreadable := readOpt(rel); exists {
			p.IptV4SavedPresent = true
			p.DetectedBackends = append(p.DetectedBackends, "/"+rel)
			if parseSavedIPTablesInputDrop(string(raw)) {
				p.IptV4SavedInputDrop = true
			}
			break
		} else if unreadable {
			p.IptV4SavedUnreadable = true
		}
	}

	// 5. Saved IPv6 ip6tables configs
	for _, rel := range []string{"etc/iptables/rules.v6", "etc/sysconfig/ip6tables"} {
		if raw, exists, unreadable := readOpt(rel); exists {
			p.IptV6SavedPresent = true
			p.DetectedBackends = append(p.DetectedBackends, "/"+rel)
			if parseSavedIPTablesInputDrop(string(raw)) {
				p.IptV6SavedInputDrop = true
			}
			break
		} else if unreadable {
			p.IptV6SavedUnreadable = true
		}
	}

	return p
}

func errCodeForRuleset(rs Ruleset) string {
	switch {
	case rs.PermissionDenied:
		return "PERMISSION_DENIED"
	case rs.GenerationChanged:
		return "CONCURRENT_MODIFICATION"
	case rs.Truncated:
		return "RESOURCE_LIMIT"
	default:
		return "FIREWALL_INSPECT_ERROR"
	}
}

func isOpaqueBPFArtifact(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"xdp", "cilium", "calico", "cgroup", "fw"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	for _, tok := range strings.FieldsFunc(low, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/' || r == ' '
	}) {
		if tok == "tc" {
			return true
		}
	}
	return false
}

func stripFWInlineComment(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func parseUFWEnabled(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		s := stripFWInlineComment(line)
		if s == "" {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "ENABLED") {
			return strings.EqualFold(strings.Trim(strings.TrimSpace(v), `"'`), "yes")
		}
	}
	return false
}

func parseUFWDefaultInput(text string) string {
	for _, line := range strings.Split(text, "\n") {
		s := stripFWInlineComment(line)
		if s == "" {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "DEFAULT_INPUT_POLICY") {
			return strings.ToUpper(strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
	return ""
}

// parseNftConfInputDrop checks for a filter input hook with drop/reject policy
// in /etc/nftables.conf while ignoring comments.
func parseNftConfInputDrop(text string) bool {
	inInputChain := false
	depth := 0
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "type filter") && strings.Contains(low, "hook input") {
			inInputChain = true
		}
		if inInputChain && (strings.Contains(low, "policy drop") || strings.Contains(low, "policy reject")) {
			return true
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if strings.Contains(line, "}") && inInputChain && depth <= 1 {
			inInputChain = false
		}
	}
	return false
}

func parseSavedIPTablesInputDrop(text string) bool {
	table := "filter"
	for _, rawLine := range strings.Split(text, "\n") {
		line := stripFWInlineComment(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "*") {
			table = strings.ToLower(strings.TrimSpace(line[1:]))
			continue
		}
		if table != "filter" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == ":INPUT" && (fields[1] == "DROP" || fields[1] == "REJECT") {
			return true
		}
		if len(fields) >= 3 && fields[0] == "-P" && fields[1] == "INPUT" && (fields[2] == "DROP" || fields[2] == "REJECT") {
			return true
		}
	}
	return false
}
