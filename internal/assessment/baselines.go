// Package assessment implements LASA's explicit security control catalog,
// selectable security baselines, custom organizational policies, and strict
// security verdict calculation.
package assessment

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"gopkg.in/yaml.v3"
)

// PolicyFile represents an optional organizational baseline policy loaded via
// --baseline-file.
type PolicyFile struct {
	APIVersion string          `yaml:"apiVersion"`
	Name       string          `yaml:"name"`
	Extends    string          `yaml:"extends"`
	Require    []string        `yaml:"require"`
	Optional   []string        `yaml:"optional"`
	Exclude    []ExcludedEntry `yaml:"exclude"`
}

// ExcludedEntry documents an explicit control exclusion with a required reason
// so excluded controls remain visible in policy accounting and never silently PASS.
type ExcludedEntry struct {
	ID     string `yaml:"id"`
	Reason string `yaml:"reason"`
}

// LoadPolicyFile reads and validates a custom organizational baseline YAML file.
func LoadPolicyFile(path string) (*PolicyFile, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- explicitly supplied by user via --baseline-file
	if err != nil {
		return nil, err
	}
	if len(raw) > 512<<10 {
		return nil, fmt.Errorf("baseline policy file exceeds 512 KiB limit")
	}
	var pf PolicyFile
	if err := yaml.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("decode baseline policy: %w", err)
	}
	if pf.APIVersion != "" && pf.APIVersion != "lasa.baseline/v1" {
		return nil, fmt.Errorf("unsupported baseline apiVersion %q (expected lasa.baseline/v1)", pf.APIVersion)
	}
	for _, ex := range pf.Exclude {
		if strings.TrimSpace(ex.ID) == "" || strings.TrimSpace(ex.Reason) == "" {
			return nil, fmt.Errorf("baseline policy exclude entries require both id and reason")
		}
	}
	return &pf, nil
}

// ResolveBaseline selects the effective security baseline from an explicit
// user request or platform auto-detection.
func ResolveBaseline(requested string, p *domain.PlatformInfo) (name string, autoDetected bool) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req != "" && req != "auto" {
		return req, false
	}
	if p != nil {
		switch p.Environment {
		case "wsl1", "wsl2":
			return "wsl", true
		case "container", "rootless-container":
			return "container", true
		}
	}
	return "general", true
}

// ComputeAssessment aggregates per-domain summaries and produces a strict
// security verdict where missing, unknown, or errored mandatory controls never
// produce a passing verdict.
func ComputeAssessment(baseline string, autoDetected bool, results []domain.ControlResult) domain.BaselineAssessment {
	a := domain.BaselineAssessment{
		Baseline:     baseline,
		AutoDetected: autoDetected,
	}
	byDomain := map[string]*domain.DomainSummary{}

	for _, r := range results {
		a.TotalControls++
		ds := byDomain[r.Domain]
		if ds == nil {
			ds = &domain.DomainSummary{Domain: r.Domain}
			byDomain[r.Domain] = ds
		}
		ds.Total++
		if r.Mandatory && r.Status != domain.ControlNotApplicable {
			a.MandatoryControls++
		}
		switch r.Status {
		case domain.ControlPass:
			a.Passed++
			ds.Passed++
		case domain.ControlFail:
			a.Failed++
			ds.Failed++
			if r.Mandatory {
				a.MandatoryFailed++
			}
		case domain.ControlUnknown:
			a.Unknown++
			ds.Unknown++
			if r.Mandatory {
				a.MandatoryUnknown++
			}
		case domain.ControlNotApplicable:
			a.NotApplicable++
			ds.NotApplicable++
		case domain.ControlError:
			a.Errors++
			ds.Errors++
			if r.Mandatory {
				a.MandatoryErrors++
			}
		case domain.ControlNotAssessed:
			a.NotAssessed++
			ds.NotAssessed++
			if r.Mandatory {
				a.MandatoryUnknown++
			}
		}
	}

	domains := make([]string, 0, len(byDomain))
	for d := range byDomain {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, d := range domains {
		a.DomainSummary = append(a.DomainSummary, *byDomain[d])
	}

	switch {
	case a.MandatoryFailed > 0:
		a.Verdict = domain.VerdictFail
		a.VerdictReason = fmt.Sprintf("%d mandatory control(s) failed under the %s baseline", a.MandatoryFailed, baseline)
	case a.MandatoryErrors > 0 || a.MandatoryUnknown > 0:
		a.Verdict = domain.VerdictInconclusive
		a.VerdictReason = fmt.Sprintf("%d mandatory control(s) could not be evaluated (%d unknown, %d error) under the %s baseline",
			a.MandatoryUnknown+a.MandatoryErrors, a.MandatoryUnknown, a.MandatoryErrors, baseline)
	case a.MandatoryControls == 0:
		a.Verdict = domain.VerdictInconclusive
		a.VerdictReason = fmt.Sprintf("no applicable mandatory controls were evaluated under the %s baseline", baseline)
	default:
		a.Verdict = domain.VerdictPass
		a.VerdictReason = fmt.Sprintf("all %d applicable mandatory control(s) passed under the %s baseline", a.MandatoryControls, baseline)
	}
	return a
}
