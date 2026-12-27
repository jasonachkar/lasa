package application

import (
	"fmt"
	"sort"
	"strings"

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
	if old.Host.ID != now.Host.ID {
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
	evals := map[string][]domain.Evaluation{}
	for _, e := range now.Evaluations {
		key := e.RuleID + ":" + stable[e.Subject]
		evals[key] = append(evals[key], e)
	}
	sources := evidenceCollectors(now.Observations)
	complete := map[string]bool{}
	for _, c := range now.Coverage {
		complete[c.Collector] = c.Complete
	}
	for id, f := range before {
		if _, ok := after[id]; ok {
			continue
		}
		reason := resolution(old, now, f, evals[f.RuleID+":"+f.StableSubject], sources, complete)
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
	d.ControlDrift = computeControlDrift(old.ControlResults, now.ControlResults)
	d.ResourceDrift = computeResourceDrift(old, now)
	return d, nil
}

func computeResourceDrift(old, now domain.Snapshot) *ResourceDriftSummary {
	rd := &ResourceDriftSummary{}
	if old.Profile != "" && now.Profile != "" && old.Profile != now.Profile {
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
		if seen {
			return true
		}
		// If Coverage list was omitted (e.g. minimal fixture), fall back to now.Complete.
		return now.Complete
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

func computeControlDrift(prev, cur []domain.ControlResult) *ControlDriftSummary {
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
			sum.Improved = append(sum.Improved, ch)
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
func resolution(old, now domain.Snapshot, f domain.Finding, evals []domain.Evaluation, sources map[string][]string, complete map[string]bool) string {
	if old.Profile != now.Profile {
		return fmt.Sprintf("scan profile changed from %s to %s", old.Profile, now.Profile)
	}
	if len(evals) == 0 {
		if strings.HasPrefix(f.StableSubject, "control:") {
			return controlResolution(now, f, sources, complete)
		}
		return "the subject was not evaluated in the current scan (removed, renamed or outside the collected scope)"
	}
	for _, e := range evals {
		if e.State != domain.NotObserved && e.State != domain.NotApplicable {
			return "the current evaluation is " + string(e.State) + ": " + e.Reason
		}
	}
	var evidence []string
	for _, e := range evals {
		evidence = append(evidence, e.Evidence...)
	}
	return evidenceResolution(now, evidence, sources, complete, "the negative evaluation has no attributable evidence and the current scan is incomplete")
}

// controlResolution resolves a disappeared catalog finding from the current
// control result. Individual vulnerability findings share LASA-PKG-004 with
// the aggregate package control and stay on the evaluation path.
func controlResolution(now domain.Snapshot, f domain.Finding, sources map[string][]string, complete map[string]bool) string {
	var result *domain.ControlResult
	for i := range now.ControlResults {
		if now.ControlResults[i].ID == f.RuleID {
			result = &now.ControlResults[i]
			break
		}
	}
	if result == nil {
		return "the subject was not evaluated in the current scan (removed, renamed or outside the collected scope)"
	}
	if result.Status != domain.ControlPass && result.Status != domain.ControlNotApplicable {
		reason := "the current control result is " + string(result.Status)
		if result.Reason != "" {
			reason += ": " + result.Reason
		}
		return reason
	}
	return evidenceResolution(now, result.Evidence, sources, complete, "the control result has no attributable evidence and the current scan is incomplete")
}

func evidenceResolution(now domain.Snapshot, evidence []string, sources map[string][]string, complete map[string]bool, missing string) string {
	collectors := map[string]bool{}
	for _, id := range evidence {
		for _, c := range sources[id] {
			collectors[c] = true
		}
	}
	if len(collectors) == 0 {
		// Without attributable evidence, only a fully complete scan can
		// establish the absence.
		if !now.Complete {
			return missing
		}
		return ""
	}
	names := make([]string, 0, len(collectors))
	for c := range collectors {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		if !complete[c] {
			return "the " + c + " collector that supplies this evidence was incomplete"
		}
	}
	return ""
}

// evidenceCollectors maps each observation to the collectors that produced
// it. Derived observations are attributed to the collectors behind their
// supporting evidence, so completeness is checked where facts originate.
func evidenceCollectors(observations []domain.Observation) map[string][]string {
	byID := make(map[string]domain.Observation, len(observations))
	for _, o := range observations {
		byID[o.ID] = o
	}
	memo := map[string][]string{}
	visiting := map[string]bool{}
	var walk func(string) []string
	walk = func(id string) []string {
		if v, ok := memo[id]; ok {
			return v
		}
		o, ok := byID[id]
		if !ok || visiting[id] {
			return nil
		}
		if !o.Derived {
			memo[id] = []string{o.Collector}
			return memo[id]
		}
		visiting[id] = true
		set := map[string]bool{}
		for _, ref := range o.Evidence {
			for _, c := range walk(ref) {
				set[c] = true
			}
		}
		visiting[id] = false
		out := make([]string, 0, len(set))
		for c := range set {
			out = append(out, c)
		}
		sort.Strings(out)
		memo[id] = out
		return out
	}
	out := make(map[string][]string, len(observations))
	for id := range byID {
		out[id] = walk(id)
	}
	return out
}
