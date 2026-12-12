// Package remediation implements LASA's counterfactual, strictly non-mutating
// remediation impact engine.
//
// SECURITY INVARIANT: This package NEVER modifies host files, firewall rules,
// services, or packages. It models remediation impact purely over a Snapshot.
package remediation

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Plan summarizes prioritized, non-mutating remediation actions computed from a Snapshot.
type Plan struct {
	HostID          string   `json:"host_id"`
	Baseline        string   `json:"baseline,omitempty"`
	TotalFailures   int      `json:"total_failures"`
	TotalFindings   int      `json:"total_findings"`
	Actions         []Action `json:"actions"`
}

// Action describes one grouped remediation step with counterfactual impact estimation.
type Action struct {
	ID                  string   `json:"id"`
	Domain              string   `json:"domain"`
	Title               string   `json:"title"`
	ImpactScore         int      `json:"impact_score"`
	ControlsResolved    []string `json:"controls_resolved,omitempty"`
	FindingsResolved    []string `json:"findings_resolved,omitempty"`
	MandatoryResolved   int      `json:"mandatory_resolved"`
	RestartRequired     bool     `json:"restart_required"`
	BlastRadius         string   `json:"blast_radius"` // low, medium, high
	RemediationGuidance string   `json:"remediation_guidance"`
	VerificationCommand string   `json:"verification_command,omitempty"`
}

// Simulate computes a deterministic counterfactual remediation plan from snap.
func Simulate(snap *domain.Snapshot) Plan {
	p := Plan{}
	if snap == nil {
		return p
	}
	p.HostID = snap.Host.ID
	if snap.Assessment != nil {
		p.Baseline = snap.Assessment.Baseline
	}

	type bucket struct {
		domain      string
		controls    []domain.ControlResult
		findings    []domain.Finding
		mandatory   int
		score       int
		restart     bool
		blast       string
		guidance    []string
		verify      string
	}

	byDomain := map[string]*bucket{}
	getBucket := func(dom string) *bucket {
		if dom == "" {
			dom = "general"
		}
		if b, ok := byDomain[dom]; ok {
			return b
		}
		b := &bucket{domain: dom, blast: "low"}
		byDomain[dom] = b
		return b
	}

	for _, c := range snap.ControlResults {
		if c.Status != domain.ControlFail {
			continue
		}
		p.TotalFailures++
		b := getBucket(c.Domain)
		b.controls = append(b.controls, c)
		w := sevWeight(c.Severity)
		if c.Mandatory {
			b.mandatory++
			w += 25
		}
		b.score += w
		if len(b.guidance) < 3 && c.Remediation != "" {
			b.guidance = append(b.guidance, c.Remediation)
		}
		if b.verify == "" && c.Verification != "" {
			b.verify = c.Verification
		}
		if c.Domain == "kernel" || c.Domain == "boot" || c.Domain == "wsl" || c.Domain == "storage" {
			b.restart = true
		}
		if c.Domain == "firewall" || c.Domain == "ssh" || c.Domain == "mac" {
			b.blast = "medium"
		}
		if c.Domain == "boot" || c.Domain == "storage" {
			b.blast = "high"
		}
	}

	for _, f := range snap.Findings {
		if f.Suppressed {
			continue
		}
		p.TotalFindings++
		dom := inferFindingDomain(f.RuleID)
		b := getBucket(dom)
		b.findings = append(b.findings, f)
		b.score += sevWeight(f.Severity) / 2
		if len(b.guidance) < 3 && f.Remediation != "" {
			b.guidance = append(b.guidance, f.Remediation)
		}
	}

	for dom, b := range byDomain {
		ctrlIDs := make([]string, 0, len(b.controls))
		for _, c := range b.controls {
			ctrlIDs = append(ctrlIDs, c.ID)
		}
		sort.Strings(ctrlIDs)
		findIDs := make([]string, 0, len(b.findings))
		for _, f := range b.findings {
			findIDs = append(findIDs, f.RuleID)
		}
		sort.Strings(findIDs)
		p.Actions = append(p.Actions, Action{
			ID:                  "REM-" + strings.ToUpper(dom),
			Domain:              dom,
			Title:               fmt.Sprintf("Remediate %s posture (%d control(s), %d finding(s))", dom, len(ctrlIDs), len(findIDs)),
			ImpactScore:         b.score,
			ControlsResolved:    ctrlIDs,
			FindingsResolved:    findIDs,
			MandatoryResolved:   b.mandatory,
			RestartRequired:     b.restart,
			BlastRadius:         b.blast,
			RemediationGuidance: strings.Join(dedup(b.guidance), " | "),
			VerificationCommand: b.verify,
		})
	}

	sort.Slice(p.Actions, func(i, j int) bool {
		if p.Actions[i].ImpactScore != p.Actions[j].ImpactScore {
			return p.Actions[i].ImpactScore > p.Actions[j].ImpactScore
		}
		return p.Actions[i].ID < p.Actions[j].ID
	})
	return p
}

func inferFindingDomain(ruleID string) string {
	u := strings.ToUpper(ruleID)
	switch {
	case strings.Contains(u, "-SSH-"):
		return "ssh"
	case strings.Contains(u, "-KRN-"):
		return "kernel"
	case strings.Contains(u, "-NET-"), strings.Contains(u, "FIREWALL"):
		return "firewall"
	case strings.Contains(u, "-PKG-"):
		return "packages"
	case strings.Contains(u, "-SVC-"):
		return "services"
	case strings.Contains(u, "-WKL-"), strings.Contains(u, "-TLS-"):
		return "workloads"
	case strings.Contains(u, "-CRED-"):
		return "credentials"
	case strings.Contains(u, "-XDOM-"):
		return "cross-domain"
	default:
		return "host"
	}
}

func sevWeight(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 100
	case "high":
		return 70
	case "medium":
		return 40
	case "low":
		return 15
	default:
		return 5
	}
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
