package application

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
)

type Drift struct {
	Schema     string           `json:"schema"`
	Previous   string           `json:"previous_scan"`
	Current    string           `json:"current_scan"`
	New        []domain.Finding `json:"new"`
	Continuing []domain.Finding `json:"continuing"`
	Resolved   []domain.Finding `json:"resolved"`
	Changed    []domain.Finding `json:"changed"`
	Unknown    []domain.Finding `json:"unknown"`
	// UnknownReasons explains, per finding fingerprint, why an absent finding
	// could not be classified as resolved.
	UnknownReasons map[string]string `json:"unknown_reasons"`
	// ControlDrift tracks explicit control-level posture changes while separating
	// genuine security improvements from lost collector visibility.
	ControlDrift *ControlDriftSummary `json:"control_drift,omitempty"`
	// ResourceDrift tracks temporal changes across listeners, packages,
	// privileged processes, baseline selection, and evidence assurance.
	ResourceDrift *ResourceDriftSummary `json:"resource_drift,omitempty"`
}

// ResourceDriftSummary records coverage-aware infrastructure and security
// posture shifts between two snapshots of the same host. Missing resources are
// reported as Removed ONLY when the supplying collector completed in the
// current snapshot under a compatible profile; otherwise they are recorded as
// VisibilityLost so incomplete scans never look like removals.
type ResourceDriftSummary struct {
	IncomparableScope       bool     `json:"incomparable_scope,omitempty"`
	IncomparableReason      string   `json:"incomparable_reason,omitempty"`
	NewListeners            []string `json:"new_listeners,omitempty"`
	RemovedListeners        []string `json:"removed_listeners,omitempty"`
	VisibilityLostListeners []string `json:"visibility_lost_listeners,omitempty"`
	AddedPackages           []string `json:"added_packages,omitempty"`
	RemovedPackages         []string `json:"removed_packages,omitempty"`
	VisibilityLostPackages  []string `json:"visibility_lost_packages,omitempty"`
	ChangedPackages         []string `json:"changed_packages,omitempty"`
	NewPrivilegedProcs      []string `json:"new_privileged_procs,omitempty"`
	BaselineChangedFrom     string   `json:"baseline_changed_from,omitempty"`
	BaselineChangedTo       string   `json:"baseline_changed_to,omitempty"`
	AssuranceDowngraded     []string `json:"assurance_downgraded,omitempty"`
	FirewallChanged         string   `json:"firewall_changed,omitempty"`
}

// ControlChange records one control transition between two snapshots.
type ControlChange struct {
	ID         string               `json:"id"`
	Domain     string               `json:"domain"`
	FromStatus domain.ControlStatus `json:"from_status"`
	ToStatus   domain.ControlStatus `json:"to_status"`
	Reason     string               `json:"reason,omitempty"`
}

// ControlDriftSummary distinguishes genuine improvements from regressions and
// lost visibility so missing collectors never look like security progress.
type ControlDriftSummary struct {
	Improved       []ControlChange `json:"improved,omitempty"`
	Regressed      []ControlChange `json:"regressed,omitempty"`
	LostVisibility []ControlChange `json:"lost_visibility,omitempty"`
	GainedCoverage []ControlChange `json:"gained_coverage,omitempty"`
}

// Diff classifies findings across two snapshots of the same host. A finding
// that disappeared is resolved only when the current snapshot explicitly
// evaluated the same rule on the same stable subject as absent or not
// applicable, using evidence from collectors that completed their declared
// scope. Gaps in unrelated collectors do not block an independently verified
// resolution; lost visibility never becomes a resolution.
func Diff(old, now domain.Snapshot) (Drift, error) {
	d := Drift{Schema: "lasa.diff/v1", Previous: old.ScanID, Current: now.ScanID, New: []domain.Finding{}, Continuing: []domain.Finding{}, Resolved: []domain.Finding{}, Changed: []domain.Finding{}, Unknown: []domain.Finding{}, UnknownReasons: map[string]string{}}
	if old.Host.ID == "" || old.Host.ID != now.Host.ID {
		return d, fmt.Errorf("cannot compare different host identities")
	}
	before := map[string]domain.Finding{}
	after := map[string]domain.Finding{}
	for _, f := range old.Findings {
		before[f.ID] = f
	}
	for _, f := range now.Findings {
		after[f.ID] = f
		prev, ok := before[f.ID]
		if !ok {
			d.New = append(d.New, f)
		} else if prev.ScoreVersion != f.ScoreVersion || prev.Priority != f.Priority || prev.Severity != f.Severity || prev.Confidence != f.Confidence || prev.Exposure != f.Exposure || prev.Suppressed != f.Suppressed {
			d.Changed = append(d.Changed, f)
		} else {
			d.Continuing = append(d.Continuing, f)
		}
	}
	stable := map[string]string{}
	for _, n := range now.Graph.Nodes {
		stable[n.ID] = n.StableID
	}
	type evaluationKey struct{ rule, subject string }
	evals := map[evaluationKey][]domain.Evaluation{}
	for _, e := range now.Evaluations {
		if stable[e.Subject] == "" {
			continue
		}
		key := evaluationKey{e.RuleID, stable[e.Subject]}
		evals[key] = append(evals[key], e)
	}
	comparison := driftComparison{old: &old, current: &now, prior: assessment.NewResolutionIndex(&old), next: assessment.NewResolutionIndex(&now)}
	for id, f := range before {
		if _, ok := after[id]; ok {
			continue
		}
		reason := comparison.resolution(f, evals[evaluationKey{f.RuleID, f.StableSubject}])
		if reason == "" {
			d.Resolved = append(d.Resolved, f)
		} else {
			d.Unknown = append(d.Unknown, f)
			d.UnknownReasons[f.ID] = reason
		}
	}
	for _, list := range [][]domain.Finding{d.New, d.Continuing, d.Resolved, d.Changed, d.Unknown} {
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	}
	d.ControlDrift = comparison.computeControlDrift(old.ControlResults, now.ControlResults)
	d.ResourceDrift = computeResourceDrift(old, now)
	return d, nil
}

func computeResourceDrift(old, now domain.Snapshot) *ResourceDriftSummary {
	rd := &ResourceDriftSummary{}
	if old.Host.OS != now.Host.OS || old.Host.Architecture != now.Host.Architecture || old.CollectionFingerprint != now.CollectionFingerprint || !old.Completed.IsZero() && !now.Completed.After(old.Completed) {
		rd.IncomparableScope = true
		rd.IncomparableReason = "The platform or collection scope changed, or the second inventory is not newer."
		return rd
	}
	if old.Profile != now.Profile {
		rd.IncomparableScope = true
		rd.IncomparableReason = fmt.Sprintf("scan profile changed (%s -> %s); removals cannot be established across incompatible visibility scopes", old.Profile, now.Profile)
		return rd
	}

	// Determine per-collector completeness in the current snapshot so incomplete
	// or failed collectors NEVER produce false removals.
	collectorComplete := func(name string) bool {
		seen := false
		for _, c := range now.Coverage {
			if c.Collector == name {
				seen = true
				if !c.Complete {
					return false
				}
			}
		}
		return seen
	}
	netComplete := collectorComplete("network")
	pkgComplete := collectorComplete("packages")

	// 1. Listeners keyed by (network_namespace, protocol, address, port)
	listenerKey := func(s domain.Socket) string {
		ep := fmt.Sprintf("%s://%s:%d", s.Protocol, s.Address, s.Port)
		if s.Namespace != "" {
			return s.Namespace + "|" + ep
		}
		return ep
	}
	oldL := map[string]bool{}
	for _, s := range old.Sockets {
		oldL[listenerKey(s)] = true
	}
	nowL := map[string]bool{}
	for _, s := range now.Sockets {
		ep := listenerKey(s)
		nowL[ep] = true
		if !oldL[ep] {
			rd.NewListeners = append(rd.NewListeners, ep)
		}
	}
	for ep := range oldL {
		if !nowL[ep] {
			if netComplete {
				rd.RemovedListeners = append(rd.RemovedListeners, ep)
			} else {
				rd.VisibilityLostListeners = append(rd.VisibilityLostListeners, ep)
			}
		}
	}

	// 2. Packages keyed by (manager, arch, name)
	pkgKey := func(p domain.Package) string {
		if p.Arch != "" {
			return p.Manager + ":" + p.Arch + ":" + p.Name
		}
		return p.Manager + ":" + p.Name
	}
	oldP := map[string]string{}
	for _, p := range old.Packages {
		oldP[pkgKey(p)] = p.Version
	}
	nowP := map[string]string{}
	for _, p := range now.Packages {
		k := pkgKey(p)
		nowP[k] = p.Version
		if ov, ok := oldP[k]; !ok {
			rd.AddedPackages = append(rd.AddedPackages, k+"@"+p.Version)
		} else if ov != p.Version {
			rd.ChangedPackages = append(rd.ChangedPackages, fmt.Sprintf("%s (%s -> %s)", k, ov, p.Version))
		}
	}
	for k, ov := range oldP {
		if _, ok := nowP[k]; !ok {
			if pkgComplete {
				rd.RemovedPackages = append(rd.RemovedPackages, k+"@"+ov)
			} else {
				rd.VisibilityLostPackages = append(rd.VisibilityLostPackages, k+"@"+ov)
			}
		}
	}

	// 3. New privileged processes scoped by (pid_namespace, executable).
	// On non-Linux snapshots, never interpret zero-valued Linux UID[1] as root;
	// evaluate portable Principal privileges/integrity where present.
	procKey := func(p domain.Process) string {
		if ns := p.Namespaces["pid"]; ns != "" {
			return ns + "|" + p.Executable
		}
		return p.Executable
	}
	isPrivProc := func(hostOS string, p domain.Process) bool {
		if p.Principal != nil {
			if len(p.Principal.Privileges) > 0 {
				return true
			}
			lvl := strings.ToLower(strings.TrimSpace(p.Principal.IntegrityLevel))
			if lvl == "system" || lvl == "high" || lvl == "root" {
				return true
			}
		}
		if hostOS == "" || strings.EqualFold(hostOS, "linux") {
			return p.Identity.UID[1] == 0 || p.Capabilities["CapEff"] != 0
		}
		return false
	}
	oldPriv := map[string]bool{}
	for _, p := range old.Processes {
		if isPrivProc(old.Host.OS, p) {
			oldPriv[procKey(p)] = true
		}
	}
	for _, p := range now.Processes {
		k := procKey(p)
		if isPrivProc(now.Host.OS, p) && p.Executable != "" && !oldPriv[k] {
			rd.NewPrivilegedProcs = append(rd.NewPrivilegedProcs, k)
			oldPriv[k] = true
		}
	}
	// 4. Baseline and assurance drift
	if old.Assessment != nil && now.Assessment != nil && old.Assessment.Baseline != now.Assessment.Baseline {
		rd.BaselineChangedFrom = old.Assessment.Baseline
		rd.BaselineChangedTo = now.Assessment.Baseline
	}
	oldAssure := map[string]domain.AssuranceLevel{}
	for _, c := range old.ControlResults {
		oldAssure[c.ID] = c.Assurance
	}
	for _, c := range now.ControlResults {
		if prev, ok := oldAssure[c.ID]; ok && c.Assurance < prev {
			rd.AssuranceDowngraded = append(rd.AssuranceDowngraded, fmt.Sprintf("%s (%s -> %s)", c.ID, prev.String(), c.Assurance.String()))
		}
	}
	// 5. Firewall posture transition
	findObs := func(s domain.Snapshot, key string) string {
		for _, o := range s.Observations {
			if o.Key == key && o.State == domain.Observed {
				return o.Value
			}
		}
		return ""
	}
	oldFW, nowFW := findObs(old, "firewall.active"), findObs(now, "firewall.active")
	if oldFW != "" && nowFW != "" && oldFW != nowFW {
		rd.FirewallChanged = fmt.Sprintf("firewall.active: %s -> %s", oldFW, nowFW)
	}

	sort.Strings(rd.NewListeners)
	sort.Strings(rd.RemovedListeners)
	sort.Strings(rd.VisibilityLostListeners)
	sort.Strings(rd.AddedPackages)
	sort.Strings(rd.RemovedPackages)
	sort.Strings(rd.VisibilityLostPackages)
	sort.Strings(rd.ChangedPackages)
	sort.Strings(rd.NewPrivilegedProcs)
	sort.Strings(rd.AssuranceDowngraded)
	if len(rd.NewListeners)+len(rd.RemovedListeners)+len(rd.VisibilityLostListeners)+len(rd.AddedPackages)+len(rd.RemovedPackages)+len(rd.VisibilityLostPackages)+len(rd.ChangedPackages)+len(rd.NewPrivilegedProcs)+len(rd.AssuranceDowngraded) == 0 && rd.BaselineChangedFrom == "" && rd.FirewallChanged == "" {
		return nil
	}
	return rd
}

func (d driftComparison) computeControlDrift(prev, cur []domain.ControlResult) *ControlDriftSummary {
	if len(prev) == 0 && len(cur) == 0 {
		return nil
	}
	oldByID := make(map[string]domain.ControlResult, len(prev))
	for _, c := range prev {
		oldByID[c.ID] = c
	}
	sum := &ControlDriftSummary{}
	for _, c := range cur {
		o, ok := oldByID[c.ID]
		if !ok || o.Status == c.Status {
			continue
		}
		ch := ControlChange{ID: c.ID, Domain: c.Domain, FromStatus: o.Status, ToStatus: c.Status, Reason: c.Reason}
		switch {
		case o.Status == domain.ControlFail && c.Status == domain.ControlPass:
			if reason := d.controlProblem(c, &o); reason != "" {
				ch.Reason = reason
				sum.LostVisibility = append(sum.LostVisibility, ch)
			} else {
				sum.Improved = append(sum.Improved, ch)
			}
		case o.Status == domain.ControlPass && c.Status == domain.ControlFail:
			sum.Regressed = append(sum.Regressed, ch)
		case (o.Status == domain.ControlPass || o.Status == domain.ControlFail) && (c.Status == domain.ControlUnknown || c.Status == domain.ControlError || c.Status == domain.ControlNotAssessed):
			sum.LostVisibility = append(sum.LostVisibility, ch)
		case (o.Status == domain.ControlUnknown || o.Status == domain.ControlError || o.Status == domain.ControlNotAssessed) && (c.Status == domain.ControlPass || c.Status == domain.ControlFail):
			sum.GainedCoverage = append(sum.GainedCoverage, ch)
		}
	}
	return sum
}

// resolution returns an empty string when the current snapshot establishes
// that a finding is resolved, otherwise the reason it remains unknown.
type driftComparison struct {
	old, current *domain.Snapshot
	prior, next  *assessment.ResolutionIndex
}

func (d driftComparison) resolution(f domain.Finding, evals []domain.Evaluation) string {
	if d.old.Profile != d.current.Profile {
		return "scan profile changed"
	}
	if !d.prior.ScopeMatches(d.next) {
		return "host platform, policy or collection scope changed"
	}
	if strings.HasPrefix(f.StableSubject, "control:") {
		expected := "control:" + f.RuleID
		if f.StableSubject != expected && !strings.HasPrefix(f.StableSubject, expected+":") {
			return "finding subject does not match the catalog control"
		}
		result := d.next.Control(f.RuleID)
		if result == nil {
			return "the control was not evaluated unambiguously in this scan"
		}
		if f.RuleVersion != result.Version {
			return "the rule version changed"
		}
		prev := d.prior.Control(f.RuleID)
		if f.StableSubject != expected && (prev == nil || len(prev.Affected) == 0 || expected+":"+prev.Affected[0] != f.StableSubject) {
			return "original affected resource cannot be verified"
		}
		return d.controlProblem(*result, prev)
	}
	if f.RuleID == "LASA-PKG-004" && strings.HasPrefix(f.StableSubject, "package:") {
		return d.packageFindingProblem(f)
	}
	if len(evals) == 0 {
		return "the subject was not evaluated in the current scan (removed, renamed or outside the collected scope)"
	}
	if !d.old.Completed.IsZero() && !d.current.Completed.After(d.old.Completed) {
		return "a newer scan is required for resolution"
	}
	for _, e := range evals {
		if e.RuleVersion != f.RuleVersion {
			return "the evaluation does not match the original rule version"
		}
		if e.State != domain.NotObserved && e.State != domain.NotApplicable {
			return "the current evaluation is " + string(e.State) + ": " + e.Reason
		}
		if reason := d.next.EvaluationProblem(e.Evidence); reason != "" {
			return reason
		}
	}
	return ""
}

func parsePackageFinding(subject string) (name, version, id string, ok bool) {
	rest, found := strings.CutPrefix(subject, "package:")
	if !found {
		return "", "", "", false
	}
	first := strings.IndexByte(rest, ':')
	last := strings.LastIndexByte(rest, ':')
	if first <= 0 || last <= first || last == len(rest)-1 {
		return "", "", "", false
	}
	return rest[:first], rest[first+1 : last], rest[last+1:], true
}

func (d driftComparison) packageFindingProblem(f domain.Finding) string {
	name, version, id, ok := parsePackageFinding(f.StableSubject)
	if !ok || name == "" || version == "" || id == "" {
		return "the original package vulnerability identity cannot be verified"
	}
	if f.RuleVersion != "" && f.RuleVersion != "1" {
		return "the rule version changed"
	}
	if !d.old.Completed.IsZero() && !d.current.Completed.After(d.old.Completed) {
		return "a newer scan is required for resolution"
	}
	st := d.current.VulnDB
	if st == nil || !st.Available {
		return "the offline vulnerability database was not available for reassessment"
	}
	if st.FutureTimestamp {
		return "the offline vulnerability database timestamp is in the future"
	}
	if st.Stale {
		return "the offline vulnerability database is stale"
	}
	if !st.DistroCovered {
		return "the offline vulnerability database does not cover this distribution"
	}
	if st.Partial {
		return "the offline vulnerability database is partial"
	}
	if len(d.current.Packages) == 0 {
		return "no installed packages were collected for vulnerability reassessment"
	}
	var pkgCount *domain.Observation
	for i := range d.current.Observations {
		o := &d.current.Observations[i]
		if o.Key == "pkg.count" {
			if pkgCount != nil {
				return "package inventory evidence is ambiguous"
			}
			pkgCount = o
		}
	}
	if pkgCount == nil {
		return "package inventory evidence is missing"
	}
	if reason := d.next.EvaluationProblem([]string{pkgCount.ID}); reason != "" {
		return reason
	}
	for _, v := range d.current.Vulnerabilities {
		if v.Package == name && v.InstalledVersion == version && v.ID == id {
			return "the current advisory match still reports this package vulnerability"
		}
	}
	return ""
}

func (d driftComparison) controlProblem(c domain.ControlResult, old *domain.ControlResult) string {
	if old != nil {
		if d.prior.Control(c.ID) == nil || d.prior.ControlBinding(*old) != d.next.ControlBinding(c) {
			return "the control version, scope, expected condition or resource identity changed"
		}
	} else if c.Version != "" {
		return "the original control could not be verified"
	}
	prior, latest := assessment.AssessmentTime(d.old, old), assessment.AssessmentTime(d.current, &c)
	if !prior.IsZero() && !latest.After(prior) {
		return "no newer assessment of the original control"
	}
	return d.next.ControlProblem(c)
}
