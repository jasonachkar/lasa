package domain

import "time"

// ControlStatus is the explicit evaluation outcome of a security control.
// A missing or inaccessible observation never produces ControlPass.
type ControlStatus string

const (
	ControlPass          ControlStatus = "PASS"
	ControlFail          ControlStatus = "FAIL"
	ControlUnknown       ControlStatus = "UNKNOWN"
	ControlNotApplicable ControlStatus = "NOT_APPLICABLE"
	ControlError         ControlStatus = "ERROR"
	ControlNotAssessed   ControlStatus = "NOT_ASSESSED"
)

// Verdict summarizes overall baseline posture independently from collector completion.
type Verdict string

const (
	VerdictPass         Verdict = "PASS"
	VerdictFail         Verdict = "FAIL"
	VerdictInconclusive Verdict = "INCONCLUSIVE"
)

// PlatformInfo captures evidence-backed host, OS, virtualization, container,
// package-manager, and WSL detection results.
type PlatformInfo struct {
	DistroID           string   `json:"distro_id,omitempty"`
	DistroVersion      string   `json:"distro_version,omitempty"`
	DistroFamily       string   `json:"distro_family,omitempty"`
	KernelVersion      string   `json:"kernel_version,omitempty"`
	Arch               string   `json:"arch,omitempty"`
	InitSystem         string   `json:"init_system,omitempty"`
	Environment        string   `json:"environment,omitempty"` // native, vm, wsl1, wsl2, container, rootless-container
	Hypervisor         string   `json:"hypervisor,omitempty"`
	PackageManager     string   `json:"package_manager,omitempty"`
	IsHostRoot         bool     `json:"is_host_root"`
	UserNamespaceRoot  bool     `json:"user_namespace_root"`
	WSLVersion         int      `json:"wsl_version,omitempty"` // 0 (not WSL), 1, or 2
	WSLInterop         State    `json:"wsl_interop,omitempty"`
	WSLAppendWinPath   State    `json:"wsl_append_win_path,omitempty"`
	WSLAutomount       State    `json:"wsl_automount,omitempty"`
	WSLAutomountMeta   State    `json:"wsl_automount_metadata,omitempty"`
	WSLSystemd         State    `json:"wsl_systemd,omitempty"`
	SecurityMechanisms []string `json:"security_mechanisms,omitempty"`
	Limitations        []string `json:"limitations,omitempty"`
}

// ResourceOutcome records one resource-scoped evaluation result inside a
// control so one insecure service, listener, identity, file, package, workload,
// namespace, or storage device is never hidden behind secure peers.
type ResourceOutcome struct {
	ResourceID   string        `json:"resource_id"`
	ResourceType string        `json:"resource_type"` // service, listener, identity, file, package, workload, namespace, storage
	ResourceName string        `json:"resource_name"`
	Status       ControlStatus `json:"status"`
	Actual       string        `json:"actual,omitempty"`
	Reason       string        `json:"reason,omitempty"`
	Namespace    string        `json:"namespace,omitempty"`
	Evidence     []string      `json:"evidence,omitempty"`
}

// ResourceCoverage explicitly reports resource discovery, applicability,
// evaluation, and truncation counts so bounded lists never imply omitted
// resources passed.
type ResourceCoverage struct {
	Discovered       int    `json:"discovered"`
	Applicable       int    `json:"applicable"`
	Evaluated        int    `json:"evaluated"`
	Omitted          int    `json:"omitted,omitempty"`
	Truncated        bool   `json:"truncated,omitempty"`
	TruncationReason string `json:"truncation_reason,omitempty"`
}

// ControlResult records one evaluated security control with explicit evidence,
// expected vs actual condition, applicability, resource-level outcomes, and limitations.
type ControlResult struct {
	Reassessment      *Reassessment     `json:"reassessment,omitempty"`
	ID                string            `json:"id"`
	Version           string            `json:"version"`
	Title             string            `json:"title"`
	Domain            string            `json:"domain"`
	Status            ControlStatus     `json:"status"`
	Severity          string            `json:"severity"`
	Confidence        string            `json:"confidence"`
	Assurance         AssuranceLevel    `json:"assurance,omitempty"`
	RequiredAssurance AssuranceLevel    `json:"required_assurance,omitempty"`
	ReasonCode        ReasonCode        `json:"reason_code,omitempty"`
	Mandatory         bool              `json:"mandatory"`
	Expected          string            `json:"expected"`
	Actual            string            `json:"actual,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	Affected          []string          `json:"affected,omitempty"`
	ResourceOutcomes  []ResourceOutcome `json:"resource_outcomes,omitempty"`
	ResourceCoverage  *ResourceCoverage `json:"resource_coverage,omitempty"`
	Evidence          []string          `json:"evidence,omitempty"`
	Explanation       string            `json:"explanation"`
	Impact            string            `json:"impact"`
	Remediation       string            `json:"remediation"`
	Verification      string            `json:"verification"`
	References        []string          `json:"references,omitempty"`
	Limitations       []string          `json:"limitations,omitempty"`
}

// DomainSummary aggregates control outcomes for a single security domain.
type DomainSummary struct {
	Domain        string `json:"domain"`
	Total         int    `json:"total"`
	Passed        int    `json:"passed"`
	Failed        int    `json:"failed"`
	Unknown       int    `json:"unknown"`
	NotApplicable int    `json:"not_applicable"`
	Errors        int    `json:"errors"`
	NotAssessed   int    `json:"not_assessed"`
}

// ConclusivePercent excludes only confirmed inapplicability. Missing,
// excluded and failed evaluations remain in the denominator.
func (a BaselineAssessment) ConclusivePercent() float64 {
	if a.TotalControls <= 0 || a.NotApplicable < 0 || a.NotApplicable >= a.TotalControls || a.Passed < 0 || a.Failed < 0 {
		return 0
	}
	n := a.TotalControls - a.NotApplicable
	if a.Passed > n || a.Failed > n-a.Passed {
		return 0
	}
	return 100 * float64(a.Passed+a.Failed) / float64(n)
}

// BaselineAssessment records the active security baseline, aggregate counts,
// and strict security verdict.
type BaselineAssessment struct {
	Baseline                 string            `json:"baseline"`
	PolicyFingerprint        string            `json:"policy_fingerprint,omitempty"`
	PolicyFingerprintVersion string            `json:"policy_fingerprint_version,omitempty"`
	AutoDetected             bool              `json:"auto_detected"`
	Verdict                  Verdict           `json:"verdict"`
	VerdictReason            string            `json:"verdict_reason"`
	TotalControls            int               `json:"total_controls"`
	MandatoryControls        int               `json:"mandatory_controls"`
	Passed                   int               `json:"passed"`
	Failed                   int               `json:"failed"`
	Unknown                  int               `json:"unknown"`
	NotApplicable            int               `json:"not_applicable"`
	Errors                   int               `json:"errors"`
	NotAssessed              int               `json:"not_assessed"`
	MandatoryFailed          int               `json:"mandatory_failed"`
	MandatoryUnknown         int               `json:"mandatory_unknown"`
	MandatoryErrors          int               `json:"mandatory_errors"`
	DomainSummary            []DomainSummary   `json:"domain_summary,omitempty"`
	AssuranceMetrics         *AssuranceMetrics `json:"assurance_metrics,omitempty"`
}

// Package represents one installed OS package collected via a read-only native
// inventory adapter.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Distro        string `json:"distro,omitempty"`
	Release       string `json:"release,omitempty"`
	Manager       string `json:"manager"`
	Origin        string `json:"origin,omitempty"`
	State         string `json:"state,omitempty"`
}

// Vulnerability records a distribution-aware vulnerability matched against an
// installed package using native package version comparison, keeping
// authoritative vendor severity separate from LASA's local runtime context.
type Vulnerability struct {
	ID               string   `json:"id"`
	Package          string   `json:"package"`
	InstalledVersion string   `json:"installed_version"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	Distro           string   `json:"distro"`
	Ecosystem        string   `json:"ecosystem"`
	Severity         string   `json:"severity"`
	SeveritySource   string   `json:"severity_source,omitempty"`
	CVSSVersion      string   `json:"cvss_version,omitempty"`
	AdvisorySource   string   `json:"advisory_source"`
	Summary          string   `json:"summary,omitempty"`
	References       []string `json:"references,omitempty"`
	Remediation      string   `json:"remediation,omitempty"`
	// Local runtime prioritization fields (distinct from authoritative Severity):
	ContextPriority  int      `json:"context_priority,omitempty"`
	RuntimeState     string   `json:"runtime_state,omitempty"` // installed, observed_running, potentially_exposed, exposure_unknown, fix_installed_runtime_stale, verified_remediation
	RunningProcesses []string `json:"running_processes,omitempty"`
	ExposedListeners []string `json:"exposed_listeners,omitempty"`
	Confinement      string   `json:"confinement,omitempty"`
	KnownExploited   bool     `json:"known_exploited,omitempty"`
	EPSSScore        float64  `json:"epss_score,omitempty"`
	RestartRequired  bool     `json:"restart_required,omitempty"`
	ContextReasons   []string `json:"context_reasons,omitempty"`
}

// VulnDBStatus reports the availability, freshness, provenance, and parse
// integrity of the local offline vulnerability advisory database used during scanning.
type VulnDBStatus struct {
	Available         bool      `json:"available"`
	Stale             bool      `json:"stale"`
	FutureTimestamp   bool      `json:"future_timestamp,omitempty"`
	Partial           bool      `json:"partial,omitempty"`
	Source            string    `json:"source,omitempty"`
	TrustModel        string    `json:"trust_model,omitempty"` // local_integrity, https_transport, signed_manifest
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
	AgeHours          int       `json:"age_hours,omitempty"`
	AdvisoryCount     int       `json:"advisory_count,omitempty"`
	InvalidRecords    int       `json:"invalid_records,omitempty"`
	UnsupportedRanges int       `json:"unsupported_ranges,omitempty"`
	WithdrawnCount    int       `json:"withdrawn_count,omitempty"`
	FeedErrors        []string  `json:"feed_errors,omitempty"`
	DistroCovered     bool      `json:"distro_covered"`
	Reason            string    `json:"reason,omitempty"`
}
