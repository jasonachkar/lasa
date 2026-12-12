package assessment

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Options configures control evaluation and baseline scoring.
type Options struct {
	Baseline     string
	Policy       *PolicyFile
	EmitFindings bool
}

// Evaluate runs the full security control catalog against a Snapshot, applies
// the active baseline (and optional custom PolicyFile), computes the strict
// BaselineAssessment verdict, and optionally synthesizes findings for
// critical/high control failures and matched critical/high package CVEs.
func Evaluate(snap *domain.Snapshot, opts Options) ([]domain.ControlResult, domain.BaselineAssessment, []domain.Finding) {
	reqBaseline := opts.Baseline
	if opts.Policy != nil && opts.Policy.Extends != "" && (reqBaseline == "" || reqBaseline == "auto") {
		reqBaseline = opts.Policy.Extends
	}
	baseline, autoDetected := ResolveBaseline(reqBaseline, snap.Platform)
	effectiveName := baseline
	if opts.Policy != nil && strings.TrimSpace(opts.Policy.Name) != "" {
		effectiveName = strings.TrimSpace(opts.Policy.Name)
		autoDetected = false
	}

	// Build host observation lookup and known observation ID set.
	obs := make(map[string]domain.Observation, len(snap.Observations))
	obsIDs := make(map[string]bool, len(snap.Observations))
	for _, o := range snap.Observations {
		if o.ID != "" {
			obsIDs[o.ID] = true
		}
		if prev, exists := obs[o.Key]; !exists || (prev.State != domain.Observed && o.State == domain.Observed) {
			obs[o.Key] = o
		}
	}

	reqOverride := map[string]bool{}
	optOverride := map[string]bool{}
	exclOverride := map[string]string{}
	if opts.Policy != nil {
		for _, id := range opts.Policy.Require {
			reqOverride[strings.ToUpper(strings.TrimSpace(id))] = true
		}
		for _, id := range opts.Policy.Optional {
			optOverride[strings.ToUpper(strings.TrimSpace(id))] = true
		}
		for _, ex := range opts.Policy.Exclude {
			exclOverride[strings.ToUpper(strings.TrimSpace(ex.ID))] = strings.TrimSpace(ex.Reason)
		}
	}

	ctx := &EvalContext{
		Snapshot: snap,
		Obs:      obs,
		Baseline: baseline,
	}

	specs := Catalog()
	results := make([]domain.ControlResult, 0, len(specs))
	var findings []domain.Finding

	for _, spec := range specs {
		mandatory := spec.IsMandatory(baseline)
		if reqOverride[spec.ID] {
			mandatory = true
		}
		if optOverride[spec.ID] {
			mandatory = false
		}

		res := domain.ControlResult{
			ID:           spec.ID,
			Version:      spec.Version,
			Title:        spec.Title,
			Domain:       spec.Domain,
			Severity:     spec.Severity,
			Mandatory:    mandatory,
			Expected:     spec.Expected,
			Explanation:  spec.Explanation,
			Impact:       spec.Impact,
			Remediation:  spec.Remediation,
			Verification: spec.Verification,
			References:   spec.References,
			Limitations:  spec.Limitations,
		}

		if exReason, excluded := exclOverride[spec.ID]; excluded {
			res.Status = domain.ControlNotAssessed
			res.Confidence = "high"
			res.Mandatory = false // Excluded by explicit policy; tracked in NotAssessed count, never counted as PASS.
			res.Reason = "excluded by organizational policy: " + exReason
			results = append(results, res)
			continue
		}

		if spec.Applicable != nil {
			if ok, reason := spec.Applicable(ctx); !ok {
				res.Status = domain.ControlNotApplicable
				res.Confidence = "high"
				res.Reason = reason
				results = append(results, res)
				continue
			}
		}

		out := spec.Evaluate(ctx)
		res.Status = out.Status
		res.Actual = out.Actual
		res.Reason = out.Reason
		res.Confidence = out.Confidence
		if res.Confidence == "" {
			res.Confidence = "medium"
		}
		res.Affected = out.Affected
		res.Evidence = out.Evidence
		results = append(results, res)

		if opts.EmitFindings && res.Status == domain.ControlFail && (res.Mandatory || res.Severity == "critical" || res.Severity == "high") {
			findings = append(findings, controlToFinding(snap.Host.ID, res, obsIDs))
		}
	}

	if opts.EmitFindings {
		var pkgEv []string
		if o, ok := obs["pkg.count"]; ok && o.ID != "" {
			pkgEv = []string{o.ID}
		}
		for _, v := range snap.Vulnerabilities {
			if v.Severity == "critical" || v.Severity == "high" || v.Severity == "medium" {
				findings = append(findings, vulnToFinding(snap.Host.ID, v, pkgEv))
			}
		}
	}

	sort.Slice(results, func(i, j int) bool { return results[i].ID < results[j].ID })
	assessment := ComputeAssessment(effectiveName, autoDetected, results)
	return results, assessment, findings
}

func controlToFinding(hostID string, r domain.ControlResult, validObs map[string]bool) domain.Finding {
	stable := "control:" + r.ID
	if len(r.Affected) > 0 {
		stable = "control:" + r.ID + ":" + r.Affected[0]
	}
	id := domain.Hash("lasa.finding/v1", hostID, r.ID, r.Version, stable)
	score := severityScore(r.Severity)
	var ev []string
	for _, eid := range r.Evidence {
		if validObs[eid] {
			ev = append(ev, eid)
		}
	}
	desc := fmt.Sprintf("%s (expected: %s; observed: %s).", r.Reason, r.Expected, r.Actual)
	if len(r.Affected) > 0 {
		desc += " Affected: " + strings.Join(r.Affected, ", ") + "."
	}
	return domain.Finding{
		ID:            id,
		RuleID:        r.ID,
		RuleVersion:   r.Version,
		Title:         r.Title,
		Description:   desc,
		Subject:       hostID,
		Subjects:      []string{hostID},
		StableSubject: stable,
		Severity:      r.Severity,
		Confidence:    r.Confidence,
		Exposure:      domain.Local,
		Evidence:      ev,
		Prerequisites: r.Limitations,
		Warnings:      []string{fmt.Sprintf("Security control %s (%s domain) evaluated against active baseline.", r.ID, r.Domain)},
		Remediation:   r.Remediation,
		Priority:      score,
		ScoreVersion:  "lasa.control/v1",
		Factors: []domain.Factor{
			{Name: "control_severity", Contribution: score, Reason: fmt.Sprintf("mandatory or high-severity %s control failed", r.Domain)},
		},
		Path: domain.AttackPath{
			ID:              domain.Hash(id, "path"),
			Entities:        []string{hostID},
			Evidence:        ev,
			ConditionalStep: r.Explanation,
			PotentialImpact: r.Impact,
			Uncertainties:   r.Limitations,
		},
	}
}

func vulnToFinding(hostID string, v domain.Vulnerability, ev []string) domain.Finding {
	stable := fmt.Sprintf("package:%s:%s:%s", v.Package, v.InstalledVersion, v.ID)
	id := domain.Hash("lasa.finding/v1", hostID, "LASA-PKG-004", "1", stable)
	fixedNote := "no fixed version published yet"
	if v.FixedVersion != "" {
		fixedNote = "fixed in " + v.FixedVersion
	}
	score := severityScore(v.Severity)
	return domain.Finding{
		ID:            id,
		RuleID:        "LASA-PKG-004",
		RuleVersion:   "1",
		Title:         fmt.Sprintf("%s affects %s (%s)", v.ID, v.Package, v.InstalledVersion),
		Description:   fmt.Sprintf("Installed package %s %s matches %s advisory %s (%s). %s", v.Package, v.InstalledVersion, v.Ecosystem, v.ID, fixedNote, v.Summary),
		Subject:       hostID,
		Subjects:      []string{hostID},
		StableSubject: stable,
		Severity:      v.Severity,
		Confidence:    "high",
		Exposure:      domain.UnknownExposure,
		Evidence:      ev,
		Warnings:      []string{fmt.Sprintf("Distribution advisory match from %s; verify reachability and active exposure in your workload.", v.AdvisorySource)},
		Remediation:   v.Remediation,
		Priority:      score,
		ScoreVersion:  "lasa.vuln/v1",
		Factors: []domain.Factor{
			{Name: "advisory_severity", Contribution: score, Reason: fmt.Sprintf("%s advisory %s (%s)", v.Ecosystem, v.ID, v.Severity)},
		},
		Path: domain.AttackPath{
			ID:              domain.Hash(id, "path"),
			Entities:        []string{hostID},
			Evidence:        ev,
			ConditionalStep: fmt.Sprintf("Package %s version %s falls within affected range of %s.", v.Package, v.InstalledVersion, v.ID),
			PotentialImpact: v.Summary,
		},
	}
}

func severityScore(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 90
	case "high":
		return 75
	case "medium":
		return 55
	case "low":
		return 30
	default:
		return 20
	}
}
