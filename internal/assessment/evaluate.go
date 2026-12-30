package assessment

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// PolicyFingerprintVersion versions the canonical policy fingerprint schema.
const PolicyFingerprintVersion = "lasa.policy-fp/v1"

// Options configures control evaluation and baseline scoring.
type Options struct {
	Baseline     string
	Policy       *PolicyFile
	EmitFindings bool
	// Selected limits evaluation without changing the catalog used by the policy fingerprint.
	Selected map[string]bool
}

// Evaluate runs the full security control catalog against a Snapshot, applies
// the active baseline (and optional custom PolicyFile), computes the strict
// BaselineAssessment verdict, and optionally synthesizes findings for
// critical/high control failures and matched critical/high package CVEs.
func Evaluate(snap *domain.Snapshot, opts Options) ([]domain.ControlResult, domain.BaselineAssessment, []domain.Finding) {
	obsIDs, byID := indexObservations(snap)
	obs, conflicts := hostObservations(snap)

	reqBaseline := opts.Baseline
	if opts.Policy != nil && opts.Policy.Extends != "" && (reqBaseline == "" || reqBaseline == "auto") {
		reqBaseline = opts.Policy.Extends
	}
	baseline, autoDetected := ResolveBaseline(reqBaseline, effectivePlatformForBaseline(snap, obs))
	effectiveName := baseline
	if opts.Policy != nil && strings.TrimSpace(opts.Policy.Name) != "" {
		effectiveName = strings.TrimSpace(opts.Policy.Name)
		autoDetected = false
	}

	reqOverride := map[string]bool{}
	optOverride := map[string]bool{}
	exclOverride := map[string]string{}
	now := snap.Completed
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if opts.Policy != nil {
		for _, ov := range opts.Policy.Overlays {
			for _, id := range NamedOverlayControls[strings.ToLower(strings.TrimSpace(ov))] {
				reqOverride[id] = true
			}
		}
		for _, id := range opts.Policy.Require {
			reqOverride[strings.ToUpper(strings.TrimSpace(id))] = true
		}
		for _, id := range opts.Policy.Optional {
			optOverride[strings.ToUpper(strings.TrimSpace(id))] = true
		}
		for _, ex := range opts.Policy.Exclude {
			id := strings.ToUpper(strings.TrimSpace(ex.ID))
			if !exclusionActive(ex, now) {
				// Expired or malformed exception is no longer honored!
				continue
			}
			exclOverride[id] = strings.TrimSpace(ex.Reason)
		}
	}

	maxFreshness := 0
	if opts.Policy != nil {
		maxFreshness = opts.Policy.MaxFreshnessHours
	}
	ctx := &EvalContext{Snapshot: snap, Obs: obs, Conflicts: conflicts, Baseline: baseline, EvalTime: now, MaxFreshnessHours: maxFreshness}

	strict := withoutPartial(ctx)
	specs := CatalogForOS(snap.Host.OS)
	results := make([]domain.ControlResult, 0, len(specs))
	var findings []domain.Finding

	for _, spec := range specs {
		if opts.Selected != nil && !opts.Selected[spec.ID] {
			continue
		}
		mandatory := spec.IsMandatory(baseline)
		if reqOverride[spec.ID] || requiredBySeverity(opts.Policy, spec.Severity) {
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
			res.ReasonCode = domain.ReasonExcludedPolicy
			res.Mandatory = false // Excluded by explicit policy; tracked in NotAssessed count, never counted as PASS.
			res.Reason = "excluded by organizational policy: " + exReason
			results = append(results, res)
			continue
		}

		if ok, reason := spec.AppliesToOS(snap.Host.OS); !ok {
			res.Status = domain.ControlNotApplicable
			res.Confidence = "high"
			res.ReasonCode = domain.ReasonNotApplicable
			res.Reason = reason
			results = append(results, res)
			continue
		}

		if spec.Applicable != nil {
			ctx.appEvidence = nil
			ctx.appUnknown = nil
			ok, reason := spec.Applicable(ctx)
			if ctx.appUnknown != nil {
				u := *ctx.appUnknown
				res.Status = u.Status
				res.Actual = u.Actual
				res.Reason = u.Reason
				res.ReasonCode = u.ReasonCode
				res.Confidence = u.Confidence
				if res.Confidence == "" {
					res.Confidence = "low"
				}
				res.Evidence = u.Evidence
				res.ReasonCode = deriveControlReasonCode(res)
				results = append(results, res)
				continue
			}
			if !ok {
				res.Status = domain.ControlNotApplicable
				res.Confidence = "high"
				res.ReasonCode = domain.ReasonNotApplicable
				res.Reason = reason
				res.Evidence = ctx.appEvidence
				refusePartial(&res, byID)
				results = append(results, res)
				continue
			}
		}

		out := spec.Evaluate(ctx)
		res.Status = out.Status
		res.Actual = out.Actual
		res.Reason = out.Reason
		res.ReasonCode = out.ReasonCode
		res.Confidence = out.Confidence
		if res.Confidence == "" {
			res.Confidence = "medium"
		}
		res.Affected = out.Affected
		res.ResourceOutcomes = out.ResourceOutcomes
		res.ResourceCoverage = out.ResourceCoverage
		res.Evidence = out.Evidence
		evaluateResourceOutcomes(spec, &res, snap)
		// Enforce aggregate <-> resource consistency invariant:
		//   - Any FAIL resource prevents aggregate PASS.
		//   - Any UNKNOWN/ERROR resource (when no resource failed) prevents aggregate PASS.
		if len(res.ResourceOutcomes) > 0 {
			hasResFail, hasResUnk := false, false
			for _, ro := range res.ResourceOutcomes {
				if ro.Status == domain.ControlFail {
					hasResFail = true
				} else if ro.Status == domain.ControlUnknown || ro.Status == domain.ControlError {
					hasResUnk = true
				}
			}
			if hasResFail && res.Status != domain.ControlFail {
				res.Status = domain.ControlFail
				res.Reason = "one or more applicable resources failed control evaluation"
			} else if !hasResFail && hasResUnk && res.Status == domain.ControlPass {
				res.Status = domain.ControlUnknown
				res.ReasonCode = domain.ReasonIncomplete
				res.Reason = "one or more applicable resources lack complete evidence; aggregate cannot pass"
			}
		}
		res.Assurance = deriveControlAssurance(res, byID)
		// Enforce optional minimum required assurance from policy or control spec.
		reqAssurance := spec.RequiredAssurance
		if opts.Policy != nil {
			if pMin := opts.Policy.RequiredAssuranceLevel(spec.ID); pMin > reqAssurance {
				reqAssurance = pMin
			}
		}
		res.RequiredAssurance = reqAssurance
		if res.Status == domain.ControlPass && reqAssurance > 0 && res.Assurance < reqAssurance {
			res.Status = domain.ControlUnknown
			res.ReasonCode = domain.ReasonIncomplete
			res.Reason = fmt.Sprintf("observed assurance (%s) is below required assurance (%s): %s", res.Assurance.String(), reqAssurance.String(), res.Reason)
		}
		// Some evaluators read values they do not list as evidence, so a pass
		// must also hold with every partial value treated as unknown.
		if res.Status == domain.ControlPass && strict != nil && spec.Evaluate(strict).Status != domain.ControlPass {
			incomplete(&res)
		}
		refusePartial(&res, byID)
		res.ReasonCode = deriveControlReasonCode(res)
		results = append(results, res)

	}
	if opts.EmitFindings {
		findings = resultsFindings(snap, results, obsIDs, obs)
	}

	sort.Slice(results, func(i, j int) bool { return results[i].ID < results[j].ID })
	assessment := ComputeAssessment(effectiveName, autoDetected, results)
	applyCoveragePolicy(&assessment, opts.Policy)
	assessment.PolicyFingerprintVersion = PolicyFingerprintVersion
	assessment.PolicyFingerprint = ComputePolicyFingerprint(baseline, effectiveName, opts.Policy, specs, now)
	assessment.AssuranceMetrics = computeAssuranceMetrics(snap, results, obs)
	return results, assessment, findings
}

// effectivePlatformForBaseline enriches snap.Platform with host OS, arch, and
// role observations on Windows and macOS snapshots without mutating snap.
// Linux snapshots pass snap.Platform through unchanged.
func effectivePlatformForBaseline(snap *domain.Snapshot, obs map[string]domain.Observation) *domain.PlatformInfo {
	if snap == nil {
		return nil
	}
	hostOS := strings.ToLower(strings.TrimSpace(snap.Host.OS))
	if hostOS == "" || hostOS == "linux" {
		return snap.Platform
	}
	var cp domain.PlatformInfo
	if snap.Platform != nil {
		cp = *snap.Platform
	}
	if cp.DistroFamily == "" {
		cp.DistroFamily = hostOS
	}
	if cp.Arch == "" {
		cp.Arch = snap.Host.Architecture
	}
	switch hostOS {
	case "windows":
		if cp.DistroID == "" {
			if strings.TrimSpace(snap.Host.Distribution) != "" {
				cp.DistroID = snap.Host.Distribution
			} else {
				cp.DistroID = "windows"
			}
		}
		isServer := strings.Contains(strings.ToLower(snap.Host.Distribution), "server")
		if o, ok := obs["win.platform.is_server"]; ok && o.State == domain.Observed && strings.EqualFold(strings.TrimSpace(o.Value), "true") {
			isServer = true
		}
		if o, ok := obs["win.wkl.ad.is_dc"]; ok && o.State == domain.Observed && strings.EqualFold(strings.TrimSpace(o.Value), "true") {
			isServer = true
		}
		if isServer && !strings.Contains(strings.ToLower(cp.DistroID), "server") {
			cp.DistroID = "windows-server"
		}
	case "darwin":
		if cp.DistroID == "" {
			cp.DistroID = "macos"
		}
		if cp.Arch == "" {
			if o, ok := obs["macos.platform.arch"]; ok && o.State == domain.Observed {
				cp.Arch = strings.TrimSpace(o.Value)
			}
		}
	}
	return &cp
}

type canonicalPolicyControl struct {
	ID                string `json:"id"`
	Version           string `json:"version"`
	Mandatory         bool   `json:"mandatory"`
	Excluded          bool   `json:"excluded,omitempty"`
	ExclusionReason   string `json:"exclusion_reason,omitempty"`
	RequiredAssurance string `json:"required_assurance,omitempty"`
}

type canonicalPolicyDoc struct {
	Version            string                   `json:"version"`
	BaseBaseline       string                   `json:"base_baseline"`
	EffectiveName      string                   `json:"effective_name"`
	PolicyAPIVersion   string                   `json:"policy_api_version"`
	Overlays           []string                 `json:"overlays,omitempty"`
	MinAssurance       string                   `json:"min_assurance,omitempty"`
	MinCoveragePercent int                      `json:"min_coverage_percent,omitempty"`
	RequireSeverity    string                   `json:"require_severity,omitempty"`
	MaxFreshnessHours  int                      `json:"max_freshness_hours,omitempty"`
	Controls           []canonicalPolicyControl `json:"controls"`
}

// exclusionActive fails closed: expired or malformed expiry timestamps never
// grant an exclusion.
func exclusionActive(ex ExcludedEntry, now time.Time) bool {
	exp, hasExp, err := ParseExpiry(ex.Expires)
	if err != nil {
		return false
	}
	return !hasExp || !now.After(exp)
}

// ComputePolicyFingerprint produces a deterministic, versioned SHA-256
// fingerprint covering the effective baseline, policy version, overlays,
// mandatory controls, required assurance levels, active exceptions, and
// freshness settings at evalTime. Two assessments with the same baseline name
// but different effective policy rules produce distinct fingerprints.
func ComputePolicyFingerprint(baseline, effectiveName string, policy *PolicyFile, specs []ControlSpec, evalTime time.Time) string {
	if len(specs) == 0 {
		bl := strings.ToLower(strings.TrimSpace(baseline))
		switch {
		case strings.HasPrefix(bl, "windows-"):
			specs = CatalogForOS("windows")
		case strings.HasPrefix(bl, "macos-"):
			specs = CatalogForOS("darwin")
		default:
			specs = CatalogForOS("linux")
		}
	}
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}
	reqOverride := map[string]bool{}
	optOverride := map[string]bool{}
	exclOverride := map[string]string{}
	apiVersion := "builtin/v1"
	var overlays []string
	minAssurance := ""
	maxFreshness := 0

	if policy != nil {
		if strings.TrimSpace(policy.APIVersion) != "" {
			apiVersion = strings.TrimSpace(policy.APIVersion)
		}
		seenOv := map[string]bool{}
		for _, ov := range policy.Overlays {
			norm := strings.ToLower(strings.TrimSpace(ov))
			if norm == "" || seenOv[norm] {
				continue
			}
			seenOv[norm] = true
			overlays = append(overlays, norm)
			for _, id := range NamedOverlayControls[norm] {
				reqOverride[id] = true
			}
		}
		sort.Strings(overlays)
		if lvl := ParseAssuranceLevel(policy.MinAssurance); lvl > 0 {
			minAssurance = lvl.String()
		}
		maxFreshness = policy.MaxFreshnessHours
		for _, id := range policy.Require {
			reqOverride[strings.ToUpper(strings.TrimSpace(id))] = true
		}
		for _, id := range policy.Optional {
			optOverride[strings.ToUpper(strings.TrimSpace(id))] = true
		}
		for _, ex := range policy.Exclude {
			id := strings.ToUpper(strings.TrimSpace(ex.ID))
			if !exclusionActive(ex, evalTime) {
				continue
			}
			exclOverride[id] = strings.TrimSpace(ex.Reason)
		}
	}

	controls := make([]canonicalPolicyControl, 0, len(specs))
	for _, spec := range specs {
		mandatory := spec.IsMandatory(baseline)
		if reqOverride[spec.ID] || requiredBySeverity(policy, spec.Severity) {
			mandatory = true
		}
		if optOverride[spec.ID] {
			mandatory = false
		}
		exReason, excluded := exclOverride[spec.ID]
		if excluded {
			mandatory = false
		}
		reqAssurance := spec.RequiredAssurance
		if policy != nil {
			if pMin := policy.RequiredAssuranceLevel(spec.ID); pMin > reqAssurance {
				reqAssurance = pMin
			}
		}
		reqAssuranceStr := ""
		if reqAssurance > 0 {
			reqAssuranceStr = reqAssurance.String()
		}
		controls = append(controls, canonicalPolicyControl{
			ID:                spec.ID,
			Version:           spec.Version,
			Mandatory:         mandatory,
			Excluded:          excluded,
			ExclusionReason:   exReason,
			RequiredAssurance: reqAssuranceStr,
		})
	}
	sort.Slice(controls, func(i, j int) bool { return controls[i].ID < controls[j].ID })

	doc := canonicalPolicyDoc{
		Version:           PolicyFingerprintVersion,
		BaseBaseline:      baseline,
		EffectiveName:     effectiveName,
		PolicyAPIVersion:  apiVersion,
		Overlays:          overlays,
		MinAssurance:      minAssurance,
		MaxFreshnessHours: maxFreshness,
		Controls:          controls,
	}
	if policy != nil {
		doc.MinCoveragePercent = policy.MinCoveragePercent
		doc.RequireSeverity = policy.RequireSeverity
	}
	raw, _ := json.Marshal(doc)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// deriveControlAssurance computes conservative, claim-specific assurance from
// the actual supporting observations ONLY. Never invents assurance from the
// control's domain name, and for conjunctive multi-observation claims uses the
// weakest (minimum) supporting observation assurance so one strong observation
// cannot inflate weak or simulated essential evidence.
func deriveControlAssurance(r domain.ControlResult, byID map[string]domain.Observation) domain.AssuranceLevel {
	if r.Status == domain.ControlUnknown || r.Status == domain.ControlError || r.Status == domain.ControlNotAssessed || r.Status == domain.ControlNotApplicable {
		return domain.AssuranceNone
	}
	if len(r.Evidence) == 0 {
		return domain.AssuranceNone
	}
	var weakest domain.AssuranceLevel
	found := false
	for _, eid := range r.Evidence {
		o, ok := byID[eid]
		if !ok {
			// Unresolved evidence reference constrains assurance to None.
			return domain.AssuranceNone
		}
		lvl := domain.ClassifyObservationAssurance(o)
		if !found || lvl < weakest {
			weakest = lvl
			found = true
		}
	}
	if !found {
		return domain.AssuranceNone
	}
	return weakest
}

func deriveControlReasonCode(r domain.ControlResult) domain.ReasonCode {
	if r.ReasonCode != "" {
		return r.ReasonCode
	}
	if r.Status == domain.ControlPass || r.Status == domain.ControlFail {
		return domain.ReasonOK
	}
	if r.Status == domain.ControlNotApplicable {
		return domain.ReasonNotApplicable
	}
	low := strings.ToLower(r.Reason + " " + r.Actual)
	switch {
	case strings.Contains(low, "permission"), strings.Contains(low, "eacces"), strings.Contains(low, "eperm"), strings.Contains(low, "root"), strings.Contains(low, "net_admin"):
		return domain.ReasonPermissionDenied
	case strings.Contains(low, "unsupported"), strings.Contains(low, "berkeley"), strings.Contains(low, "ndb"):
		return domain.ReasonUnsupportedKernel
	case strings.Contains(low, "stale"), strings.Contains(low, "future timestamp"):
		return domain.ReasonStaleEvidence
	case strings.Contains(low, "budget"), strings.Contains(low, "limit"):
		return domain.ReasonBudgetExhausted
	case strings.Contains(low, "namespace"):
		return domain.ReasonUnassessedNamespace
	case strings.Contains(low, "conflict"), strings.Contains(low, "drift"):
		return domain.ReasonConflictingEvidence
	case strings.Contains(low, "incomplete"), strings.Contains(low, "partial"):
		return domain.ReasonIncomplete
	default:
		return domain.ReasonMissingEvidence
	}
}

func computeAssuranceMetrics(snap *domain.Snapshot, results []domain.ControlResult, obs map[string]domain.Observation) *domain.AssuranceMetrics {
	m := &domain.AssuranceMetrics{
		TotalControls:       len(results),
		AssuranceBreakdown:  map[string]int{},
		ReasonCodeBreakdown: map[string]int{},
		OfflineMode:         true,
	}
	applicable := 0
	assessed := 0
	for _, r := range results {
		if r.Status != domain.ControlNotApplicable {
			applicable++
		}
		if r.Status == domain.ControlPass || r.Status == domain.ControlFail {
			assessed++
		}
		m.AssuranceBreakdown[r.Assurance.String()]++
		if r.ReasonCode != "" && r.ReasonCode != domain.ReasonOK {
			m.ReasonCodeBreakdown[string(r.ReasonCode)]++
		}
	}
	m.AssessedControls = assessed
	if applicable > 0 {
		m.CompletenessPercent = float64(assessed) * 100.0 / float64(applicable)
	}
	for _, c := range snap.Coverage {
		m.CollectorsTotal++
		if c.Complete {
			m.CollectorsComplete++
		}
	}
	if snap.Platform != nil {
		if snap.Platform.IsHostRoot {
			m.PrivilegeScope = "host_root"
		} else if snap.Platform.UserNamespaceRoot {
			m.PrivilegeScope = "userns_root"
		} else {
			m.PrivilegeScope = "unprivileged"
		}
	}
	if snap.VulnDB != nil && snap.VulnDB.Available && !snap.VulnDB.Stale && !snap.VulnDB.FutureTimestamp && !snap.VulnDB.Partial && snap.VulnDB.DistroCovered {
		m.VulnDBFresh = true
	}
	if o, ok := obs["firewall.listeners_unassessed_ns_count"]; ok && o.State == domain.Observed {
		var n int
		if _, err := fmt.Sscanf(o.Value, "%d", &n); err == nil {
			m.UnassessedNamespaces = n
		}
	}
	return m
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

// RebuildAssessment applies the original policy to the combination of retained
// results and refreshed results. It never re-evaluates an unselected control.
func RebuildAssessment(s *domain.Snapshot, original domain.BaselineAssessment, policy *PolicyFile) (domain.BaselineAssessment, []domain.Finding) {
	a := ComputeAssessment(original.Baseline, original.AutoDetected, s.ControlResults)
	applyCoveragePolicy(&a, policy)
	a.PolicyFingerprintVersion = original.PolicyFingerprintVersion
	a.PolicyFingerprint = original.PolicyFingerprint
	obs := make(map[string]domain.Observation)
	ids := make(map[string]bool, len(s.Observations))
	for _, o := range s.Observations {
		ids[o.ID] = true
		if o.Subject == s.Host.ID || o.Subject == "" {
			obs[o.Key] = o
		}
	}
	for _, o := range s.HistoricalObservations {
		ids[o.ID] = true
	}
	a.AssuranceMetrics = computeAssuranceMetrics(s, s.ControlResults, obs)
	return a, resultsFindings(s, s.ControlResults, ids, obs)
}

func resultsFindings(snap *domain.Snapshot, results []domain.ControlResult, obsIDs map[string]bool, obs map[string]domain.Observation) []domain.Finding {
	var findings []domain.Finding
	for _, res := range results {
		if res.Status == domain.ControlFail && (res.Mandatory || res.Severity == "critical" || res.Severity == "high") {
			findings = append(findings, controlToFinding(snap.Host.ID, res, obsIDs))
		}
	}

	{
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

	return findings
}

// refusePartial keeps incomplete collection from reading as a clean result.
func refusePartial(res *domain.ControlResult, byID map[string]domain.Observation) {
	if res.Status != domain.ControlPass && res.Status != domain.ControlNotApplicable {
		return
	}
	for _, id := range res.Evidence {
		if byID[id].Completeness == domain.CompletenessPartial {
			incomplete(res)
			return
		}
	}
}

func incomplete(res *domain.ControlResult) {
	res.Status = domain.ControlUnknown
	res.ReasonCode = domain.ReasonIncomplete
	res.Reason = "some of the configuration this control reads was unreadable or too large to read in full"
}

// withoutPartial returns nil when nothing is partial.
func withoutPartial(ctx *EvalContext) *EvalContext {
	strict := *ctx
	strict.Obs = maps.Clone(ctx.Obs)
	found := false
	for key, o := range strict.Obs {
		if o.Completeness == domain.CompletenessPartial {
			o.State, o.Value, o.ReasonCode = domain.Unknown, "", domain.ReasonIncomplete
			strict.Obs[key], found = o, true
		}
	}
	if !found {
		return nil
	}
	return &strict
}

func indexObservations(snap *domain.Snapshot) (map[string]bool, map[string]domain.Observation) {
	ids := make(map[string]bool, len(snap.Observations))
	byID := make(map[string]domain.Observation, len(snap.Observations))
	for _, o := range snap.Observations {
		if o.ID != "" {
			ids[o.ID] = true
			byID[o.ID] = o
		}
	}
	return ids, byID
}

// hostObservations builds the host observation lookup with conflict
// provenance. Conflicting Observed values for the same subject and key (or host
// level key) degrade to Unknown and keep every conflicting observation ID.
// Observations scoped to another subject are excluded.
func hostObservations(snap *domain.Snapshot) (map[string]domain.Observation, map[string][]string) {
	obs := make(map[string]domain.Observation, len(snap.Observations))
	conflicts := make(map[string][]string)
	for _, o := range snap.Observations {
		if hostScopeMismatch(o, snap.Host) {
			continue
		}
		if cids, conflicted := conflicts[o.Key]; conflicted {
			if o.ID != "" && !containsString(cids, o.ID) {
				conflicts[o.Key] = append(cids, o.ID)
			}
			continue
		}
		prev, exists := obs[o.Key]
		if !exists {
			obs[o.Key] = o
			continue
		}
		sameOrHost := prev.Subject == o.Subject ||
			((prev.Subject == "" || prev.Subject == snap.Host.ID) && (o.Subject == "" || o.Subject == snap.Host.ID))
		if sameOrHost && prev.State == domain.Observed && o.State == domain.Observed {
			if strings.TrimSpace(prev.Value) != strings.TrimSpace(o.Value) {
				var cids []string
				if prev.ID != "" {
					cids = append(cids, prev.ID)
				}
				if o.ID != "" && o.ID != prev.ID {
					cids = append(cids, o.ID)
				}
				conflicts[o.Key] = cids
				obs[o.Key] = domain.Observation{
					ID:         prev.ID,
					Subject:    prev.Subject,
					Key:        o.Key,
					State:      domain.Unknown,
					Source:     prev.Source,
					ReasonCode: domain.ReasonConflictingEvidence,
				}
			}
			continue
		}
		if prev.State != domain.Observed && o.State == domain.Observed {
			obs[o.Key] = o
		}
	}

	return obs, conflicts
}

func newEvalContext(snap *domain.Snapshot, baseline string, now time.Time, maxFreshness int) *EvalContext {
	obs, conflicts := hostObservations(snap)
	return &EvalContext{Snapshot: snap, Obs: obs, Conflicts: conflicts, Baseline: baseline, EvalTime: now, MaxFreshnessHours: maxFreshness}
}
