//go:build linux

// Package firewall performs strictly read-only native Linux firewall inspection
// using kernel Netlink (nftables), kernel getsockopt (legacy iptables/ip6tables),
// and persistent configuration parsing, with conservative IPv4/IPv6 policy
// reasoning, listener correlation, and runtime-vs-persistent drift detection.
package firewall

// Family identifies a Netfilter address family.
type Family string

const (
	FamilyIP     Family = "ip"
	FamilyIP6    Family = "ip6"
	FamilyInet   Family = "inet"
	FamilyARP    Family = "arp"
	FamilyBridge Family = "bridge"
	FamilyNetdev Family = "netdev"
	FamilyOther  Family = "other"
)

// Hook identifies a Netfilter base-chain hook point.
type Hook string

const (
	HookPrerouting  Hook = "prerouting"
	HookInput       Hook = "input"
	HookForward     Hook = "forward"
	HookOutput      Hook = "output"
	HookPostrouting Hook = "postrouting"
	HookIngress     Hook = "ingress"
	HookNone        Hook = ""
)

// Policy is a base-chain default verdict.
type Policy string

const (
	PolicyAccept  Policy = "accept"
	PolicyDrop    Policy = "drop"
	PolicyUnknown Policy = "unknown"
)

// Verdict is a rule action/verdict.
type Verdict string

const (
	VerdictAccept     Verdict = "accept"
	VerdictDrop       Verdict = "drop"
	VerdictReject     Verdict = "reject"
	VerdictJump       Verdict = "jump"
	VerdictGoto       Verdict = "goto"
	VerdictReturn     Verdict = "return"
	VerdictMasquerade Verdict = "masquerade"
	VerdictDNAT       Verdict = "dnat"
	VerdictSNAT       Verdict = "snat"
	VerdictRedirect   Verdict = "redirect"
	VerdictContinue   Verdict = "continue"
	VerdictUnknown    Verdict = "unknown"
)

// Table represents one kernel firewall table.
type Table struct {
	Family  Family
	Name    string
	Dormant bool
}

// Chain represents one base or regular firewall chain.
type Chain struct {
	Backend  string // nftables, iptables-nft, iptables-legacy, ip6tables-legacy
	NetNS    string // network namespace identity, e.g. net:[4026531992]
	Family   Family
	Table    string
	Name     string
	Type     string // filter, nat, route
	Hook     Hook
	Priority int32
	Policy   Policy
	IsBase   bool
	Rules    []Rule
}

// Match captures a decoded packet-matching predicate inside a rule.
type Match struct {
	Kind   string   // iifname, oifname, l4proto, src_addr, dst_addr, sport, dport, ct_state, set_lookup, fib, other
	Op     string   // eq, neq, lt, lte, gt, gte, in_set, bitmask
	Values []string // normalized values (e.g. "lo", "tcp", "22", "80-443", "established", "10.0.0.0/8")
	Invert bool
}

// Rule represents one firewall rule inside a chain.
type Rule struct {
	Handle             uint64
	Family             Family
	Table              string
	Chain              string
	Matches            []Match
	Verdict            Verdict
	TargetChain        string
	IsNAT              bool
	HasUnsupportedExpr bool
	UnsupportedExprs   []string
	IsIptablesCompat   bool
}

// Set represents a named nftables set, map, or verdict map.
type Set struct {
	Family    Family
	Table     string
	Name      string
	IsMap     bool
	IsVerdict bool
	Dynamic   bool
	Elements  []string
}

// Ruleset captures a read-only kernel dump from one backend (nftables or legacy iptables).
type Ruleset struct {
	Backend           string // nftables, iptables-nft, iptables-legacy, ip6tables-legacy
	NetNS             string
	Generation        uint32
	Complete          bool
	Truncated         bool
	GenerationChanged bool
	PermissionDenied  bool
	UnsupportedKernel bool
	Present           bool // true when backend tables exist in kernel
	Error             string
	Tables            []Table
	Chains            []Chain
	Rules             []Rule
	Sets              []Set
}

// PersistentConfig captures saved host firewall configurations independently
// from live runtime kernel state. Configuration alone never proves runtime
// enforcement.
type PersistentConfig struct {
	UFWPresent           bool
	UFWEnabled           bool
	UFWDefaultInputDeny  bool
	UFWPolicyKnown       bool
	UFWUnreadable        bool
	FirewalldPresent     bool
	FirewalldRunning     bool
	FirewalldDefaultZone string
	FirewalldUnreadable  bool
	NftConfPresent       bool
	NftConfInputDrop     bool
	NftConfUnreadable    bool
	IptV4SavedPresent    bool
	IptV4SavedInputDrop  bool
	IptV4SavedUnreadable bool
	IptV6SavedPresent    bool
	IptV6SavedInputDrop  bool
	IptV6SavedUnreadable bool
	DetectedBackends     []string
	ReadErrors           []string
}

// FamilyPosture summarizes conservative effective filtering for one IP family (IPv4 or IPv6).
type FamilyPosture struct {
	Family               string // ipv4, ipv6
	RuntimeObserved      bool
	Complete             bool
	ActiveFiltering      bool // true ONLY when live kernel filter base chains actively filter input
	DefaultInputDeny     bool // true ONLY when at least one complete live filter input chain drops by default AND no broad unconditional accept overrides it
	BroadAcceptOverride  bool // true when a default-drop chain has an unconditional non-loopback accept rule
	BaseInputChains      int
	UnsupportedExprCount int
	Backend              string
	Reason               string
}

// NamespaceRulesets bundles the live rulesets collected inside one network namespace.
type NamespaceRulesets struct {
	NetNS    string
	NFT      Ruleset
	LegacyV4 Ruleset
	LegacyV6 Ruleset
}

// NamespacePosture summarizes the evaluated IPv4/IPv6 firewall posture for one network namespace.
type NamespacePosture struct {
	NetNS         string
	IPv4          FamilyPosture
	IPv6          FamilyPosture
	RuntimeActive bool
	DualStackDeny bool
}

// ListenerExposure classifies how observed local firewall filtering affects a listening socket.
type ListenerExposure struct {
	NetNS          string // network namespace of the listening socket
	Protocol       string // tcp, udp
	Family         string // ipv4, ipv6
	Address        string
	Port           uint16
	ProcessName    string
	PID            int
	Classification string // locally_bound, blocked_by_local_filter, allowed_by_local_filter, conditionally_reachable, unknown
	Reason         string
}

// DriftItem documents a semantic discrepancy between persistent config and live runtime state.
type DriftItem struct {
	Code   string
	Detail string
}

// PolicyAssessment aggregates IPv4, IPv6, namespace postures, drift, opaque BPF,
// and listener correlation results.
type PolicyAssessment struct {
	NetNS                    string
	IPv4                     FamilyPosture
	IPv6                     FamilyPosture
	NamespacePostures        map[string]NamespacePosture
	Backends                 []string
	RuntimeActive            bool // true only if IPv4 and/or IPv6 has confirmed live kernel filtering
	RuntimeKnown             bool
	DualStackDeny            bool // true ONLY when BOTH IPv4 and IPv6 have complete confirmed default-deny without broad accept override
	UnassessedNamespaceCount int
	OpaqueBPFPresent         bool
	OpaqueBPFDetails         []string
	Drift                    []DriftItem
	Listeners                []ListenerExposure
	Limitations              []string
}
