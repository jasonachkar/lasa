package application

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/correlation"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
	"github.com/jasonachkar/lasa/internal/report"
)

type observationIdentity struct{ subject, key, resource, namespace string }

func identityOf(o domain.Observation) observationIdentity {
	return observationIdentity{o.Subject, o.Key, o.ResourceID, o.Namespace}
}

type refreshEvidence struct {
	coverage   map[string]domain.Coverage
	previous   map[string]domain.Observation
	current    map[string]domain.Observation
	byIdentity map[observationIdentity][]domain.Observation
	selected   map[string]bool
	untouched  map[string]bool
}

func (p refreshPlan) index(prev, fresh domain.Snapshot) (*refreshEvidence, error) {
	r := &refreshEvidence{
		coverage:   make(map[string]domain.Coverage),
		previous:   make(map[string]domain.Observation, len(prev.Observations)),
		current:    make(map[string]domain.Observation, len(fresh.Observations)),
		byIdentity: make(map[observationIdentity][]domain.Observation),
		selected:   make(map[string]bool), untouched: make(map[string]bool),
	}
	coverage := make(map[string]domain.Coverage, len(prev.Coverage))
	for _, c := range prev.Coverage {
		if !p.collectors[c.Collector] {
			continue
		}
		if coverage[c.Collector].Collector != "" || c.Version == "" || c.Started.Before(prev.Started) || c.Completed.Before(c.Started) || c.Completed.After(prev.Completed) {
			return nil, errors.New("invalid or duplicate original collector window")
		}
		coverage[c.Collector] = c
	}
	latest := map[string]time.Time{}
	for _, c := range prev.ControlResults {
		if c.Reassessment != nil {
			for _, id := range c.Reassessment.EvidenceIDs {
				if t := c.Reassessment.LatestAt; t.After(latest[id]) {
					latest[id] = t
				}
			}
		}
	}
	validOriginal := func(o domain.Observation) bool {
		if o.OSScope != "" && o.OSScope != prev.Host.OS {
			return false
		}
		if !p.collectors[o.Collector] {
			return true
		}
		c, ok := coverage[o.Collector]
		if !ok {
			return false
		}
		if o.At.After(prev.Completed) {
			return !o.At.After(latest[o.ID])
		}
		return !o.At.Before(c.Started) && !o.At.After(c.Completed)
	}
	for _, o := range prev.HistoricalObservations {
		if o.ID == "" || r.previous[o.ID].ID != "" || !validOriginal(o) || o.At.After(fresh.Started) || o.At.Before(prev.Started) {
			return nil, errors.New("invalid superseded observation")
		}
		r.previous[o.ID] = o
	}
	for _, o := range prev.Observations {
		if o.ID == "" || r.previous[o.ID].ID != "" || !validOriginal(o) || o.At.After(fresh.Started) || o.At.Before(prev.Started) || (o.At.After(prev.Completed) && o.At.After(latest[o.ID])) {
			return nil, errors.New("invalid or ambiguous historical observation")
		}
		r.previous[o.ID] = o
	}
	for _, c := range fresh.Coverage {
		if !p.collectors[c.Collector] || r.coverage[c.Collector].Collector != "" || c.Version == "" || c.Started.Before(fresh.Started) || c.Completed.Before(c.Started) || c.Completed.After(fresh.Completed) {
			return nil, errors.New("invalid collector identity or collection window")
		}
		r.coverage[c.Collector] = c
	}
	for _, c := range coverage {
		if newSource, ok := r.coverage[c.Collector]; ok && (c.Version != newSource.Version || c.Scope != newSource.Scope) {
			return nil, fmt.Errorf("collector %s changed version or scope, run a full scan", newSource.Collector)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.collectors)) {
		c, ok := r.coverage[name]
		if !ok || !c.Complete && c.Successful == 0 && c.Inconclusive+c.Skipped > 0 && !hasObservations(fresh, name) {
			return nil, fmt.Errorf("collector %s unavailable, original evidence retained", name)
		}
	}
	for _, o := range fresh.Observations {
		c, ok := r.coverage[o.Collector]
		if !ok || o.ID == "" || o.Key == "" || o.Source == "" || o.At.Before(c.Started) || o.At.After(c.Completed) || o.OSScope != fresh.Host.OS {
			return nil, errors.New("invalid source or collection time in fresh evidence")
		}
		if _, exists := r.current[o.ID]; exists {
			return nil, errors.New("ambiguous fresh observation ID")
		}
		r.current[o.ID] = o
		key := identityOf(o)
		r.byIdentity[key] = append(r.byIdentity[key], o)
	}
	for _, c := range prev.ControlResults {
		if !p.targets[c.ID] {
			for _, id := range evidenceIDs(c) {
				r.untouched[id] = true
			}
		}
	}
	return r, nil
}
func hasObservations(s domain.Snapshot, collector string) bool {
	for _, o := range s.Observations {
		if o.Collector == collector {
			return true
		}
	}
	return false
}
func evidenceIDs(c domain.ControlResult) []string {
	ids := slices.Clone(c.Evidence)
	for _, x := range c.ResourceOutcomes {
		ids = append(ids, x.Evidence...)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
func resourceIDs(c domain.ControlResult, host string) []string {
	ids := []string{host}
	for _, r := range c.ResourceOutcomes {
		if r.ResourceID != "" {
			ids = append(ids, r.ResourceID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// A disappeared subject remains bound to its original identity across retries.
// The replacement result cannot establish the old resource's security state.
func originalResources(c domain.ControlResult, host string) []string {
	if c.ReasonCode == domain.ReasonResourceDisappeared && c.Reassessment != nil {
		return slices.Clone(c.Reassessment.ResourceIDs)
	}
	return resourceIDs(c, host)
}

func conclusive(status domain.ControlStatus) bool {
	return status == domain.ControlPass || status == domain.ControlFail || status == domain.ControlNotApplicable
}

func (r *refreshEvidence) receipt(old, next domain.ControlResult, spec assessment.ControlSpec, fresh domain.Snapshot, original time.Time) (*domain.Reassessment, error) {
	if old.ID != next.ID || next.Version != old.Version || next.Mandatory != old.Mandatory {
		return nil, fmt.Errorf("control policy changed for %s", old.ID)
	}
	receipt := &domain.Reassessment{OriginalAt: original, LatestAt: fresh.Completed, OriginalStatus: old.Status, PreviousStatus: old.Status, UpdatedStatus: next.Status, Profile: fresh.Profile, ScanID: fresh.ScanID, BootID: fresh.Host.BootID, ScannerVersion: fresh.ScannerVersion, EvidenceIDs: evidenceIDs(next), ResourceIDs: resourceIDs(next, fresh.Host.ID)}
	if old.Reassessment != nil {
		receipt.OriginalStatus = old.Reassessment.OriginalStatus
	}
	sources := spec.Collectors()
	for _, name := range sources {
		c := r.coverage[name]
		receipt.Collectors = append(receipt.Collectors, domain.CollectorReceipt{ID: name, Version: c.Version, Completed: c.Completed, Complete: c.Complete})
	}
	if next.ReasonCode == domain.ReasonResourceDisappeared {
		receipt.ResourceIDs = originalResources(old, fresh.Host.ID)
		return receipt, nil
	}
	for _, id := range receipt.EvidenceIDs {
		o, ok := r.current[id]
		if !ok || !slices.Contains(sources, o.Collector) {
			return nil, fmt.Errorf("unbound evidence for %s", old.ID)
		}
		if o.ResourceID != "" {
			receipt.ResourceIDs = append(receipt.ResourceIDs, o.ResourceID)
		}
		r.selected[id] = true
	}
	slices.Sort(receipt.ResourceIDs)
	receipt.ResourceIDs = slices.Compact(receipt.ResourceIDs)
	for _, id := range evidenceIDs(old) {
		before, ok := r.previous[id]
		if !ok { // The source may have been superseded by a prior, narrower refresh.
			return nil, fmt.Errorf("historical evidence unavailable for %s, run a full assessment", old.ID)
		}
		same := r.byIdentity[identityOf(before)]
		if len(same) == 0 {
			if conclusive(next.Status) || len(receipt.EvidenceIDs) == 0 && before.State == domain.Observed {
				return nil, fmt.Errorf("evidence subject or resource changed for %s", old.ID)
			}
			continue
		}
		for _, o := range same {
			if before.Collector != o.Collector || !slices.Contains(sources, o.Collector) || before.Source != o.Source && before.State == domain.Observed && o.State == domain.Observed {
				return nil, fmt.Errorf("evidence source changed for %s", old.ID)
			}
		}
	}
	return receipt, nil
}

// mergeObservations follows only the selected provenance closure. A changed
// shared fact is archived separately so it cannot affect future evaluation.
func (r *refreshEvidence) mergeObservations(prev domain.Snapshot, out *domain.Snapshot) error {
	work := slices.Sorted(maps.Keys(r.selected))
	replace := make(map[observationIdentity]bool, len(work))
	for len(work) > 0 {
		id := work[len(work)-1]
		work = work[:len(work)-1]
		o, ok := r.current[id]
		if !ok {
			return errors.New("refresh references unavailable evidence")
		}
		replace[identityOf(o)] = true
		for _, dep := range o.Evidence {
			if !r.selected[dep] {
				work = append(work, dep)
				r.selected[dep] = true
			}
		}
	}
	out.HistoricalObservations = nil
	out.Observations = make([]domain.Observation, 0, len(prev.Observations)+len(r.selected))
	for _, o := range prev.HistoricalObservations {
		if !r.untouched[o.ID] {
			continue
		}
		if !r.selected[o.ID] {
			out.HistoricalObservations = append(out.HistoricalObservations, o)
			continue
		}
		if identityOf(o) != identityOf(r.current[o.ID]) || o.Collector != r.current[o.ID].Collector {
			return errors.New("archived evidence identifier belongs to a different resource")
		}
		// An A -> B -> A re-observation uses the old content ID. Keep the
		// unselected control's original time and date the new evidence in its receipt.
		out.Observations = append(out.Observations, o)
		delete(r.selected, o.ID)
	}
	for _, o := range prev.Observations {
		if o.Derived && o.Collector == "graph" {
			continue
		}
		if !replace[identityOf(o)] {
			out.Observations = append(out.Observations, o)
			continue
		}
		if r.untouched[o.ID] {
			if r.selected[o.ID] {
				// A content ID shared with an unselected result retains its original
				// timestamp. The fresh receipt dates the re-observation independently.
				out.Observations = append(out.Observations, o)
				delete(r.selected, o.ID)
			} else {
				out.HistoricalObservations = append(out.HistoricalObservations, o)
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(r.selected)) {
		out.Observations = append(out.Observations, r.current[id])
	}
	active := make(map[string]bool, len(out.Observations))
	for _, o := range out.Observations {
		if active[o.ID] {
			return errors.New("ambiguous refreshed observation identity")
		}
		active[o.ID] = true
	}
	for _, o := range out.Observations {
		for _, id := range o.Evidence {
			if !active[id] {
				return errors.New("an unselected observation depends on superseded evidence, run a full scan")
			}
		}
	}
	sort.Slice(out.HistoricalObservations, func(i, j int) bool { return out.HistoricalObservations[i].ID < out.HistoricalObservations[j].ID })
	return nil
}

func (p refreshPlan) merge(ctx context.Context, prev, fresh domain.Snapshot, e Engine) (ReassessResult, error) {
	var result ReassessResult
	index, err := p.index(prev, fresh)
	if err != nil {
		return result, err
	}
	next := make(map[string]domain.ControlResult, len(fresh.ControlResults))
	for _, c := range fresh.ControlResults {
		next[c.ID] = c
	}
	out := cloneCollected(prev)
	out.EvidenceManifest = nil
	out.PolicySummary = nil
	out.Complete = prev.Complete && fresh.Complete
	out.Vulnerabilities = slices.Clone(prev.Vulnerabilities)
	out.VulnDB = prev.VulnDB
	if p.targets["LASA-PKG-004"] {
		out.Packages = fresh.Packages
		out.Vulnerabilities = fresh.Vulnerabilities
		out.VulnDB = fresh.VulnDB
	}
	out.ControlResults = slices.Clone(prev.ControlResults)
	for i, before := range out.ControlResults {
		if !p.targets[before.ID] {
			continue
		}
		after, ok := next[before.ID]
		if !ok {
			return ReassessResult{}, fmt.Errorf("missing refreshed result for %s", before.ID)
		}
		if (len(before.ResourceOutcomes) > 0 || before.ReasonCode == domain.ReasonResourceDisappeared) && !slices.Equal(originalResources(before, prev.Host.ID), resourceIDs(after, fresh.Host.ID)) {
			// A new process or inode cannot close a finding for an old one.
			// Retain historical subject IDs in the receipt, never as fresh PASS evidence.
			after.Status = domain.ControlUnknown
			after.ReasonCode = domain.ReasonResourceDisappeared
			after.Reason = "The resource set changed. Run a full assessment to establish the new scope."
			after.Confidence = "low"
			after.Assurance = domain.AssuranceNone
			after.Actual = ""
			after.Affected = nil
			after.Evidence = nil
			after.ResourceOutcomes = nil
			after.ResourceCoverage = nil
		}
		after.Reassessment, err = index.receipt(before, after, p.specs[before.ID], fresh, prev.Completed)
		if err != nil {
			return ReassessResult{}, err
		}
		out.ControlResults[i] = after
		if before.Status != after.Status {
			result.ChangedIDs = append(result.ChangedIDs, after.ID)
			if before.Status == domain.ControlUnknown && conclusive(after.Status) {
				result.ResolvedCount++
			}
		}
	}
	if err := index.mergeObservations(prev, &out); err != nil {
		return ReassessResult{}, err
	}
	if _, err := graph.BuildContext(ctx, &out); err != nil {
		return ReassessResult{}, fmt.Errorf("rebuild assessment graph: %w", err)
	}
	correlation.Evaluate(&out, e.Rules)
	correlation.EvaluateCrossDomain(&out)
	summary, findings := assessment.RebuildAssessment(&out, *prev.Assessment, p.policy)
	out.Assessment = &summary
	seen := make(map[string]bool, len(out.Findings))
	for _, f := range out.Findings {
		seen[f.ID] = true
	}
	for _, f := range findings {
		if !seen[f.ID] {
			out.Findings = append(out.Findings, f)
			seen[f.ID] = true
		}
	}
	out = domain.SanitizeSnapshot(out)
	out.Sort()
	if size, err := report.Size(out); err != nil {
		return ReassessResult{}, err
	} else if size > report.MaxInput {
		return ReassessResult{}, report.ErrExportLimit
	}
	if err := ctx.Err(); err != nil {
		return ReassessResult{}, err
	}
	result.Snapshot = out
	result.TargetedCount = len(p.targets)
	result.CompletedAt = fresh.Completed
	slices.Sort(result.ChangedIDs)
	return result, nil
}
