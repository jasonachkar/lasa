package application

import (
	"fmt"
	"sort"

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

// ResourceDriftSummary records discrete infrastructure/security posture shifts
// between two snapshots of the same host.
type ResourceDriftSummary struct {
	NewListeners         []string `json:"new_listeners,omitempty"`
	RemovedListeners     []string `json:"removed_listeners,omitempty"`
	AddedPackages        []string `json:"added_packages,omitempty"`
	RemovedPackages      []string `json:"removed_packages,omitempty"`
	ChangedPackages      []string `json:"changed_packages,omitempty"`
	NewPrivilegedProcs   []string `json:"new_privileged_procs,omitempty"`
	BaselineChangedFrom  string   `json:"baseline_changed_from,omitempty"`
	BaselineChangedTo    string   `json:"baseline_changed_to,omitempty"`
	AssuranceDowngraded  []string `json:"assurance_downgraded,omitempty"`
	FirewallChanged      string   `json:"firewall_changed,omitempty"`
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
		reason := resolution(old, now, evals[f.RuleID+":"+f.StableSubject], sources, complete)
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
	// 1. Listeners
	oldL := map[string]bool{}
	for _, s := range old.Sockets {
		oldL[fmt.Sprintf("%s://%s:%d", s.Protocol, s.Address, s.Port)] = true
	}
	nowL := map[string]bool{}
	for _, s := range now.Sockets {
		ep := fmt.Sprintf("%s://%s:%d", s.Protocol, s.Address, s.Port)
		nowL[ep] = true
		if !oldL[ep] {
			rd.NewListeners = append(rd.NewListeners, ep)
		}
	}
	for ep := range oldL {
		if !nowL[ep] {
			rd.RemovedListeners = append(rd.RemovedListeners, ep)
		}
	}
	// 2. Packages
	oldP := map[string]string{}
	for _, p := range old.Packages {
		oldP[p.Manager+":"+p.Name] = p.Version
	}
	nowP := map[string]string{}
	for _, p := range now.Packages {
		k := p.Manager + ":" + p.Name
		nowP[k] = p.Version
		if ov, ok := oldP[k]; !ok {
			rd.AddedPackages = append(rd.AddedPackages, k+"@"+p.Version)
		} else if ov != p.Version {
			rd.ChangedPackages = append(rd.ChangedPackages, fmt.Sprintf("%s (%s -> %s)", k, ov, p.Version))
		}
	}
	for k, ov := range oldP {
		if _, ok := nowP[k]; !ok {
			rd.RemovedPackages = append(rd.RemovedPackages, k+"@"+ov)
		}
	}
	// 3. New privileged processes (euid 0 or non-zero effective caps)
	oldPriv := map[string]bool{}
	for _, p := range old.Processes {
		if p.Identity.UID[1] == 0 || p.Capabilities["CapEff"] != 0 {
			oldPriv[p.Executable] = true
		}
	}
	for _, p := range now.Processes {
		if (p.Identity.UID[1] == 0 || p.Capabilities["CapEff"] != 0) && p.Executable != "" && !oldPriv[p.Executable] {
			rd.NewPrivilegedProcs = append(rd.NewPrivilegedProcs, p.Executable)
			oldPriv[p.Executable] = true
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
	sort.Strings(rd.AddedPackages)
	sort.Strings(rd.RemovedPackages)
	sort.Strings(rd.ChangedPackages)
	sort.Strings(rd.NewPrivilegedProcs)
	sort.Strings(rd.AssuranceDowngraded)
	if len(rd.NewListeners)+len(rd.RemovedListeners)+len(rd.AddedPackages)+len(rd.RemovedPackages)+len(rd.ChangedPackages)+len(rd.NewPrivilegedProcs)+len(rd.AssuranceDowngraded) == 0 && rd.BaselineChangedFrom == "" && rd.FirewallChanged == "" {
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

// resolution returns an empty string when the evaluations establish that a
// finding is resolved, otherwise the reason it remains unknown.
func resolution(old, now domain.Snapshot, evals []domain.Evaluation, sources map[string][]string, complete map[string]bool) string {
	if old.Profile != now.Profile {
		return fmt.Sprintf("scan profile changed from %s to %s", old.Profile, now.Profile)
	}
	if len(evals) == 0 {
		return "the subject was not evaluated in the current scan (removed, renamed or outside the collected scope)"
	}
	for _, e := range evals {
		if e.State != domain.NotObserved && e.State != domain.NotApplicable {
			return "the current evaluation is " + string(e.State) + ": " + e.Reason
		}
	}
	collectors := map[string]bool{}
	for _, e := range evals {
		for _, id := range e.Evidence {
			for _, c := range sources[id] {
				collectors[c] = true
			}
		}
	}
	if len(collectors) == 0 {
		// Without attributable evidence, only a fully complete scan can
		// establish the absence.
		if !now.Complete {
			return "the negative evaluation has no attributable evidence and the current scan is incomplete"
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
