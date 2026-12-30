package vuln

import (
	"math"
	"strings"
	"time"
)

// ApplicabilityStatus distinguishes verified vulnerability impact from
// unverified product/version matches or stale threat intelligence.
type ApplicabilityStatus string

const (
	ApplicabilityConfirmedAffected    ApplicabilityStatus = "confirmed_affected"
	ApplicabilityPotentiallyAffected  ApplicabilityStatus = "potentially_affected"
	ApplicabilityConfirmedNotAffected ApplicabilityStatus = "confirmed_not_affected"
	ApplicabilityUnknown              ApplicabilityStatus = "unknown_applicability"
	ApplicabilityStaleIntel           ApplicabilityStatus = "stale_intelligence"
)

// IntelMetadata captures offline-cached threat-intelligence enrichment signals.
// IMPORTANT: EPSS is a vulnerability-level prediction across the wild, NOT a
// probability that a specific LASA-assessed host will be compromised.
type IntelMetadata struct {
	CISAKEV         bool      `json:"cisa_kev,omitempty"`
	EPSSScore       float64   `json:"epss_score,omitempty"` // 0.0 .. 1.0 (vulnerability-level)
	EPSSPercentile  float64   `json:"epss_percentile,omitempty"`
	Source          string    `json:"source,omitempty"`
	IntelUpdatedAt  time.Time `json:"intel_updated_at,omitempty"`
	MaxIntelAgeDays int       `json:"max_intel_age_days,omitempty"`
}

// ApplicabilityInput describes verified local evidence used to assess whether
// a vulnerability advisory actually applies to an asset.
type ApplicabilityInput struct {
	VersionMatched     bool
	BuildMatched       bool
	BackportFixed      bool
	PatchSuperseded    bool
	ServiceExposed     bool
	ServiceRunning     *bool
	ControlMitigated   bool
	AssetCriticality   string // critical, high, medium, low
	Severity           string // critical, high, medium, low
	EvidenceConfidence string // high, medium, low
	TrustImpactFactor  float64
	Intel              IntelMetadata
	EvaluatedAt        time.Time
}

// RiskPrioritizationIndex is a transparent, versioned (v1) defensive triage
// score in [0, 100]. It is explicitly NOT a compromise probability.
type RiskPrioritizationIndex struct {
	Version          string              `json:"version"`
	Score            int                 `json:"score"`
	Applicability    ApplicabilityStatus `json:"applicability"`
	CISAKEV          bool                `json:"cisa_kev"`
	EPSSScore        float64             `json:"epss_score,omitempty"`
	IsCompromiseProb bool                `json:"is_compromise_probability"` // Always false
	Rationale        []string            `json:"rationale,omitempty"`
	PriorityChangers []string            `json:"priority_changers,omitempty"`
}

// AssessApplicabilityAndRPI computes conservative applicability and a transparent
// versioned RiskPrioritizationIndex without ever claiming exploit guarantees or
// host-specific compromise probability.
func AssessApplicabilityAndRPI(in ApplicabilityInput) RiskPrioritizationIndex {
	at := in.EvaluatedAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	rpi := RiskPrioritizationIndex{
		Version:          "rpi-v1",
		CISAKEV:          in.Intel.CISAKEV,
		EPSSScore:        clamp01(in.Intel.EPSSScore),
		IsCompromiseProb: false,
	}

	maxAgeDays := in.Intel.MaxIntelAgeDays
	if maxAgeDays <= 0 || maxAgeDays > 3650 {
		maxAgeDays = 30
	}
	if !in.Intel.IntelUpdatedAt.IsZero() && (at.Before(in.Intel.IntelUpdatedAt) || at.Sub(in.Intel.IntelUpdatedAt) >= time.Duration(maxAgeDays)*24*time.Hour) {
		rpi.Applicability = ApplicabilityStaleIntel
		rpi.Rationale = append(rpi.Rationale, "offline vulnerability intelligence is outside the freshness window")
	} else if in.BackportFixed || in.PatchSuperseded {
		rpi.Applicability = ApplicabilityConfirmedNotAffected
		rpi.Rationale = append(rpi.Rationale, "distribution backport or superseding patch addresses advisory")
		rpi.Score = 0
		return rpi
	} else if in.VersionMatched && in.BuildMatched && strings.EqualFold(strings.TrimSpace(in.EvidenceConfidence), "high") && (in.ServiceRunning == nil || *in.ServiceRunning) {
		rpi.Applicability = ApplicabilityConfirmedAffected
		rpi.Rationale = append(rpi.Rationale, "product version, build, and high-confidence inventory match advisory")
	} else if in.VersionMatched && in.ServiceRunning != nil && !*in.ServiceRunning {
		rpi.Applicability = ApplicabilityPotentiallyAffected
		rpi.Rationale = append(rpi.Rationale, "installed version matches advisory, but the related service is not running")
	} else if in.VersionMatched {
		rpi.Applicability = ApplicabilityPotentiallyAffected
		rpi.Rationale = append(rpi.Rationale, "version matches advisory but build/feature applicability unverified")
	} else {
		rpi.Applicability = ApplicabilityUnknown
		rpi.Rationale = append(rpi.Rationale, "insufficient version/firmware provenance to confirm applicability")
	}

	// Base severity contribution (0..40).
	score := severityBasePoints(in.Severity)
	rpi.Rationale = append(rpi.Rationale, "severity="+in.Severity)

	// Known exploitation (CISA KEV) (+25).
	if in.Intel.CISAKEV {
		score += 25
		rpi.Rationale = append(rpi.Rationale, "listed in offline CISA KEV catalog")
	}

	// Vulnerability-level EPSS signal (+0..15; explicitly not host compromise probability).
	if rpi.EPSSScore > 0 {
		pts := math.Round(rpi.EPSSScore * 15)
		score += pts
		rpi.Rationale = append(rpi.Rationale, "vulnerability-level EPSS signal applied (not host compromise probability)")
	}

	// Asset criticality (+0..10).
	score += criticalityBonus(in.AssetCriticality)

	// Exposure (+10) & compensating mitigation (-12).
	if in.ServiceExposed {
		score += 10
		rpi.Rationale = append(rpi.Rationale, "relevant service observed exposed")
	}
	if in.ControlMitigated {
		score -= 12
		rpi.Rationale = append(rpi.Rationale, "verified protective control reduces exposure")
	}

	// Bounded trust-relationship impact (+0..10).
	if in.TrustImpactFactor > 0 {
		score += clamp01(in.TrustImpactFactor) * 10
	}

	// A visibility gap does not establish risk reduction.

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	rpi.Score = int(math.Round(score))
	rpi.PriorityChangers = priorityChangers(in, rpi.Applicability)
	return rpi
}

func priorityChangers(in ApplicabilityInput, status ApplicabilityStatus) []string {
	var out []string
	if status != ApplicabilityConfirmedNotAffected {
		out = append(out, "verified distribution backport or superseding patch")
	}
	if in.ServiceRunning == nil {
		out = append(out, "verified runtime service state")
	}
	if !in.ServiceExposed {
		out = append(out, "verified exposure of the affected service")
	}
	if !in.ControlMitigated {
		out = append(out, "verified defensive control that blocks the relevant attack path")
	}
	if !strings.EqualFold(strings.TrimSpace(in.EvidenceConfidence), "high") || !in.BuildMatched {
		out = append(out, "high-confidence package revision and vendor build evidence")
	}
	if in.Intel.IntelUpdatedAt.IsZero() {
		out = append(out, "fresh offline vulnerability intelligence")
	}
	return out
}

func severityBasePoints(sev string) float64 {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 40
	case "high":
		return 30
	case "medium":
		return 20
	case "low":
		return 10
	default:
		return 10
	}
}

func criticalityBonus(c string) float64 {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "critical":
		return 10
	case "high":
		return 7
	case "medium":
		return 4
	default:
		return 0
	}
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
