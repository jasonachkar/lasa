package domain

// AssuranceLevel ranks how strongly an evidence item or control outcome is
// substantiated (LASA Assurance Model Levels 1-5). Higher levels represent
// stronger empirical guarantees; declared config alone never achieves kernel
// enforcement or cryptographic attestation levels.
type AssuranceLevel int

const (
	AssuranceNone            AssuranceLevel = 0 // No evidence collected
	AssuranceDeclaredConfig  AssuranceLevel = 1 // Parsed from on-disk configuration only
	AssuranceRuntimeObserved AssuranceLevel = 2 // Observed from live procfs/sysfs/process/socket state
	AssuranceCrossValidated  AssuranceLevel = 3 // Corroborated across independent config + runtime sources
	AssuranceKernelEnforced  AssuranceLevel = 4 // Verified directly from live kernel enforcement interface (Netlink, LSM, syscall)
	AssuranceTrustedAttested AssuranceLevel = 5 // Cryptographically verified against an authenticated external/hardware trust anchor
)

// String returns the canonical snake_case name for the assurance level.
func (a AssuranceLevel) String() string {
	switch a {
	case AssuranceDeclaredConfig:
		return "declared_config"
	case AssuranceRuntimeObserved:
		return "runtime_observed"
	case AssuranceCrossValidated:
		return "cross_validated"
	case AssuranceKernelEnforced:
		return "kernel_enforced"
	case AssuranceTrustedAttested:
		return "trusted_attested"
	default:
		return "none"
	}
}

// ReasonCode classifies why an observation or control reached an incomplete,
// unknown, excluded, or failing state without conflating distinct causes.
type ReasonCode string

const (
	ReasonOK                  ReasonCode = "OK"
	ReasonPermissionDenied    ReasonCode = "PERMISSION_DENIED"
	ReasonUnsupportedKernel   ReasonCode = "UNSUPPORTED_KERNEL"
	ReasonStaleEvidence       ReasonCode = "STALE_EVIDENCE"
	ReasonBudgetExhausted     ReasonCode = "BUDGET_EXHAUSTED"
	ReasonUnassessedNamespace ReasonCode = "UNASSESSED_NAMESPACE"
	ReasonConflictingEvidence ReasonCode = "CONFLICTING_EVIDENCE"
	ReasonExcludedPolicy      ReasonCode = "EXCLUDED_POLICY"
	ReasonMissingEvidence     ReasonCode = "MISSING_EVIDENCE"
	ReasonResourceDisappeared ReasonCode = "RESOURCE_DISAPPEARED"
	ReasonNotApplicable       ReasonCode = "NOT_APPLICABLE"
	ReasonParseError          ReasonCode = "PARSE_ERROR"
	ReasonIncomplete          ReasonCode = "INCOMPLETE"
	ReasonUnsupportedPlatform ReasonCode = "UNSUPPORTED_PLATFORM"
	ReasonAPIUnavailable      ReasonCode = "API_UNAVAILABLE"
	ReasonProtectedResource   ReasonCode = "PROTECTED_RESOURCE"
	ReasonIntegrityFailure    ReasonCode = "INTEGRITY_FAILURE"
	ReasonNotConfigured       ReasonCode = "NOT_CONFIGURED"
	ReasonPartialEvidence     ReasonCode = "PARTIAL_EVIDENCE"
)

// VerificationCoverage records exact inventory and verification completeness
// for subset-vulnerable security checks (such as binary signature checks).
// A partial scan with zero failures MUST NOT establish comprehensive PASS.
type VerificationCoverage struct {
	TotalApplicable  int  `json:"total_applicable"`
	Discovered       int  `json:"discovered"`
	Verified         int  `json:"verified"`
	Failed           int  `json:"failed"`
	Skipped          int  `json:"skipped"`
	Unavailable      int  `json:"unavailable"`
	Truncated        bool `json:"truncated,omitempty"`
	CoverageComplete bool `json:"coverage_complete"`
}

// ComputeComplete sets CoverageComplete strictly when every applicable resource
// was discovered and verified with zero skips, zero unavailable errors, and no
// inventory truncation.
func (vc *VerificationCoverage) ComputeComplete() {
	vc.CoverageComplete = !vc.Truncated &&
		vc.TotalApplicable > 0 &&
		vc.Discovered >= vc.TotalApplicable &&
		vc.Verified == vc.Discovered &&
		vc.Skipped == 0 &&
		vc.Unavailable == 0
}

// LimitationString formats a concise, deterministic coverage limitation message.
func (vc VerificationCoverage) LimitationString(scope string) string {
	state := "incomplete"
	if vc.CoverageComplete {
		state = "complete"
	}
	trunc := ""
	if vc.Truncated {
		trunc = " truncated=true"
	}
	return "verification coverage (" + scope + ") " + state + ": " +
		"applicable=" + itoaSimple(vc.TotalApplicable) +
		" discovered=" + itoaSimple(vc.Discovered) +
		" verified=" + itoaSimple(vc.Verified) +
		" failed=" + itoaSimple(vc.Failed) +
		" skipped=" + itoaSimple(vc.Skipped) +
		" unavailable=" + itoaSimple(vc.Unavailable) + trunc
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// AssuranceMetrics summarizes multi-dimensional evidence quality across a scan.
// LASA intentionally reports completeness, assurance distribution, and freshness
// separately instead of collapsing them into a single misleading security score.
type AssuranceMetrics struct {
	TotalControls        int            `json:"total_controls"`
	AssessedControls     int            `json:"assessed_controls"`
	CompletenessPercent  float64        `json:"completeness_percent"`
	AssuranceBreakdown   map[string]int `json:"assurance_breakdown,omitempty"`
	ReasonCodeBreakdown  map[string]int `json:"reason_code_breakdown,omitempty"`
	CollectorsTotal      int            `json:"collectors_total"`
	CollectorsComplete   int            `json:"collectors_complete"`
	PrivilegeScope       string         `json:"privilege_scope,omitempty"`
	OfflineMode          bool           `json:"offline_mode"`
	VulnDBFresh          bool           `json:"vulndb_fresh"`
	UnassessedNamespaces int            `json:"unassessed_namespaces,omitempty"`
}

// ClassifyObservationAssurance derives a conservative LASA Assurance Level from
// an observation's source, collector, and state when not explicitly tagged.
// Simulated or unobserved evidence NEVER receives runtime/kernel assurance.
func ClassifyObservationAssurance(o Observation) AssuranceLevel {
	if o.State != Observed || o.Source == "counterfactual-sim" {
		return AssuranceNone
	}
	if o.Assurance > 0 {
		return o.Assurance
	}
	switch {
	case o.Collector == "firewall" && (hasPrefixAny(o.Source, "kernel:", "netlink:")):
		return AssuranceKernelEnforced
	case o.Collector == "kernel" && hasPrefixAny(o.Source, "/proc/sys/", "/sys/"):
		return AssuranceKernelEnforced
	case o.Collector == "mac" && hasPrefixAny(o.Source, "/sys/fs/selinux", "/sys/kernel/security", "/sys/module/apparmor"):
		return AssuranceKernelEnforced
	case o.Collector == "logging" && hasPrefixAny(o.Source, "netlink:audit"):
		return AssuranceKernelEnforced
	case o.Collector == "firewall" && o.Source == "kernel+config":
		return AssuranceCrossValidated
	case hasPrefixAny(o.Source, "/proc", "/sys", "process inventory", "netlink", "kernel"):
		return AssuranceRuntimeObserved
	default:
		return AssuranceDeclaredConfig
	}
}

func hasPrefixAny(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if len(s) >= len(p) && s[:len(p)] == p {
			return true
		}
	}
	return false
}
