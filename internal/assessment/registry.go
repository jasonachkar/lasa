package assessment

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Legacy selections are retained for policies and historical lookup only.
// A retired compound check requires all its successors. Never fan out an
// exclusion to independent controls the operator did not explicitly exempt.
var legacySelections = map[string][]string{
	"LASA-SSH-017": {"LASA-SSH-009"},
	"LASA-SSH-019": {"LASA-SSH-013"},
	"LASA-SVC-010": {"LASA-SVC-005"},
	"LASA-SVC-011": {"LASA-SVC-006"},
	"LASA-MAC-007": {"LASA-MAC-005"},
	"LASA-MAC-009": {"LASA-MAC-006"},
	"LASA-SVC-007": {"LASA-SVC-012", "LASA-SVC-013"},
	"LASA-SVC-008": {"LASA-SVC-015", "LASA-SVC-016"},
	"LASA-SVC-009": {"LASA-SVC-018", "LASA-PER-006"},
}

// Successors translates an identifier without changing a historical report.
func Successors(id string) []string {
	id = strings.ToUpper(strings.TrimSpace(id))
	if targets, ok := legacySelections[id]; ok {
		return slices.Clone(targets)
	}
	return []string{id}
}

func (s ControlSpec) LegacyIDs() []string {
	var ids []string
	for name, targets := range legacySelections {
		if slices.Contains(targets, s.ID) {
			ids = append(ids, name)
		}
	}
	sort.Strings(ids)
	return ids
}

// PredicateID canonicalizes equivalent constraint spellings independently of
// titles, remediation text, severity, framework references and baseline.
func (s ControlSpec) PredicateID() string {
	platform := "linux"
	if len(s.SupportedOS) > 0 {
		platform = strings.Join(s.SupportedOS, ",")
	}
	condition := strings.ToLower(strings.Join(strings.Fields(s.Expected), " "))
	if key, vals, ok := strings.Cut(condition, " in ["); ok && strings.HasSuffix(vals, "]") {
		condition = key + " = " + strings.ReplaceAll(strings.TrimSuffix(vals, "]"), ", ", " or ")
	}
	if key, vals, ok := strings.Cut(condition, " = "); ok {
		options := strings.Split(vals, " or ")
		for i, v := range options {
			switch v {
			case "true", "yes", "on", "enabled":
				options[i] = "1"
			case "false", "no", "off", "disabled":
				options[i] = "0"
			}
		}
		sort.Strings(options)
		condition = key + "=" + strings.Join(options, "|")
	}
	return platform + "/" + condition
}

func (pf *PolicyFile) normalize() error {
	if pf.Extends != "" && !IsValidBaseline(pf.Extends) {
		return fmt.Errorf("unknown baseline %q", pf.Extends)
	}
	if pf.MaxFreshnessHours < 0 || int64(pf.MaxFreshnessHours) > math.MaxInt64/int64(time.Hour) {
		return fmt.Errorf("invalid max_freshness_hours")
	}
	if pf.MinCoveragePercent < 0 || pf.MinCoveragePercent > 100 {
		return fmt.Errorf("min_coverage_percent must be between 0 and 100")
	}
	pf.RequireSeverity = strings.ToLower(strings.TrimSpace(pf.RequireSeverity))
	switch pf.RequireSeverity {
	case "", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("unsupported require_severity %q", pf.RequireSeverity)
	}
	known := map[string]bool{}
	for _, s := range Catalog() {
		known[s.ID] = true
	}
	check := func(id string, allowGroup bool) ([]string, error) {
		ids := Successors(id)
		if !allowGroup && len(ids) > 1 {
			return nil, fmt.Errorf("ambiguous override for retired group %s: list controls explicitly (%s)", id, strings.Join(ids, ", "))
		}
		for _, v := range ids {
			if !known[v] {
				return nil, fmt.Errorf("unknown control %q", id)
			}
		}
		return ids, nil
	}
	seen := map[string]string{}
	claim := func(id, field string) error {
		if other, ok := seen[id]; ok {
			return fmt.Errorf("baseline policy conflict: control %s in %s and %s", id, other, field)
		}
		seen[id] = field
		return nil
	}
	for _, set := range []struct {
		field string
		list  *[]string
	}{{"require", &pf.Require}, {"optional", &pf.Optional}} {
		var resolved []string
		for _, raw := range *set.list {
			ids, err := check(raw, set.field == "require")
			if err != nil {
				return err
			}
			for _, id := range ids {
				if err := claim(id, set.field); err != nil {
					return err
				}
				resolved = append(resolved, id)
			}
		}
		*set.list = resolved
	}
	for i, ex := range pf.Exclude {
		ids, err := check(ex.ID, false)
		if err != nil {
			return err
		}
		if err := claim(ids[0], "exclude"); err != nil {
			return err
		}
		pf.Exclude[i].ID = ids[0]
	}
	if len(pf.ControlAssurance) > 0 {
		levels := make(map[string]string, len(pf.ControlAssurance))
		for raw, level := range pf.ControlAssurance {
			ids, err := check(raw, true)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if _, exists := levels[id]; exists {
					return fmt.Errorf("duplicate assurance for %s", id)
				}
				levels[id] = level
			}
		}
		pf.ControlAssurance = levels
	}
	return nil
}

func requiredBySeverity(p *PolicyFile, severity string) bool {
	return p != nil && p.RequireSeverity != "" && severityScore(severity) >= severityScore(p.RequireSeverity)
}

func applyCoveragePolicy(a *domain.BaselineAssessment, p *PolicyFile) {
	if p == nil || p.MinCoveragePercent == 0 || a.Verdict != domain.VerdictPass {
		return
	}
	if a.ConclusivePercent() < float64(p.MinCoveragePercent) {
		a.Verdict = domain.VerdictInconclusive
		a.VerdictReason = fmt.Sprintf("Conclusive coverage is %.1f%%. The policy requires at least %d%%.", a.ConclusivePercent(), p.MinCoveragePercent)
	}
}
