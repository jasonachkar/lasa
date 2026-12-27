package assessment

import (
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// ResolutionIndex validates affirmative evidence of change. It deliberately
// considers the contributing collectors, not the global success bit. Build
// once for a snapshot and reuse it across controls and finding comparisons.
type ResolutionIndex struct {
	snap     *domain.Snapshot
	obs      map[string]*domain.Observation
	coverage map[string]domain.Coverage
	controls map[string]*domain.ControlResult
	scope    string
}

func NewResolutionIndex(s *domain.Snapshot) *ResolutionIndex {
	x := &ResolutionIndex{snap: s, obs: make(map[string]*domain.Observation, len(s.Observations)), coverage: map[string]domain.Coverage{}, controls: map[string]*domain.ControlResult{}}
	type observationKey struct{ subject, resource, key, namespace string }
	first := make(map[observationKey]*domain.Observation, len(s.Observations))
	for i := range s.Observations {
		o := &s.Observations[i]
		k := observationKey{o.Subject, o.ResourceID, o.Key, o.Namespace}
		if prior, ok := first[k]; ok {
			if prior == nil || prior.State != o.State || prior.Value != o.Value {
				if prior != nil {
					x.obs[prior.ID] = nil
				}
				first[k] = nil
				x.obs[o.ID] = nil
				continue
			}
		} else {
			first[k] = o
		}
		if _, ok := x.obs[o.ID]; ok {
			x.obs[o.ID] = nil
		} else {
			x.obs[o.ID] = o
		}
	}
	for i := range s.ControlResults {
		c := &s.ControlResults[i]
		if _, ok := x.controls[c.ID]; ok {
			x.controls[c.ID] = nil
		} else {
			x.controls[c.ID] = c
		}
	}
	for _, c := range s.Coverage {
		if _, ok := x.coverage[c.Collector]; ok {
			c.Complete = false
		}
		x.coverage[c.Collector] = c
	}
	for _, o := range x.obs {
		if o != nil && first[observationKey{o.Subject, o.ResourceID, o.Key, o.Namespace}] == nil {
			x.obs[o.ID] = nil
		}
	}
	scope := []string{"lasa.control.scope/v1", s.Host.ID, s.Host.OS, s.Host.Architecture, s.Profile, s.CollectionFingerprint}
	if a := s.Assessment; a != nil {
		scope = append(scope, a.Baseline, a.PolicyFingerprintVersion, a.PolicyFingerprint)
	}
	x.scope = domain.Hash(scope...)
	return x
}

func (x *ResolutionIndex) Control(id string) *domain.ControlResult { return x.controls[id] }

// ControlBinding has no observation values. A change of collection scope,
// policy, rule semantics or resource set creates a different comparison.
func (x *ResolutionIndex) ControlBinding(c domain.ControlResult) string {
	ids := make([]string, 0, len(c.ResourceOutcomes))
	for _, r := range c.ResourceOutcomes {
		ids = append(ids, domain.Hash(r.ResourceType, r.Namespace, r.ResourceID))
	}
	if len(ids) == 0 {
		ids = append(ids, c.Affected...)
	}
	slices.Sort(ids)
	sources := make([]string, 0, len(c.Evidence))
	for _, id := range c.Evidence {
		o := x.obs[id]
		if o == nil {
			return ""
		}
		version := x.coverage[o.Collector].Version
		if c.Reassessment != nil {
			for _, col := range c.Reassessment.Collectors {
				if col.ID == o.Collector {
					version = col.Version
					break
				}
			}
		}
		sources = append(sources, domain.Hash(o.Key, o.Collector, version, o.Subject, o.ResourceID, o.Namespace))
	}
	slices.Sort(sources)
	return domain.Hash(x.scope, c.ID, c.Version, c.Expected, domain.Hash(ids...), domain.Hash(sources...))
}

func AssessmentTime(s *domain.Snapshot, c *domain.ControlResult) time.Time {
	if c != nil && c.Reassessment != nil {
		return c.Reassessment.LatestAt
	}
	return s.Completed
}

func (x *ResolutionIndex) ScopeMatches(other *ResolutionIndex) bool { return x.scope == other.scope }

func (x *ResolutionIndex) ControlProblem(c domain.ControlResult) string {
	if c.ID == "" || x.controls[c.ID] == nil {
		return "missing or duplicate control result"
	}
	if c.Status != domain.ControlPass && c.Status != domain.ControlNotApplicable {
		return "the current control result is " + string(c.Status)
	}
	if c.RequiredAssurance > c.Assurance && c.Status == domain.ControlPass {
		return "insufficient assurance for the required policy"
	}
	if rc := c.ResourceCoverage; rc != nil && (rc.Truncated || rc.Omitted != 0 || rc.Evaluated < rc.Applicable || rc.Evaluated > len(c.ResourceOutcomes)) {
		return "resource coverage is incomplete"
	}
	if len(c.Evidence) == 0 {
		return "the control result has no attributable evidence"
	}
	if len(c.Evidence) > maxProofItems || len(c.ResourceOutcomes) > maxProofItems {
		return "control evidence exceeds the comparison budget"
	}
	subjects := map[string]bool{x.snap.Host.ID: true}
	refs := slices.Clone(c.Evidence)
	for _, r := range c.ResourceOutcomes {
		if r.ResourceID == "" || subjects[r.ResourceID] || r.Status != domain.ControlPass && r.Status != domain.ControlNotApplicable || len(r.Evidence) == 0 {
			return "resource identity or outcome is incomplete"
		}
		if len(refs)+len(r.Evidence) > maxProofItems {
			return "resource evidence exceeds the comparison budget"
		}
		subjects[r.ResourceID] = true
		refs = append(refs, r.Evidence...)
	}
	until := x.snap.Completed
	coverage := x.coverage
	if receipt := c.Reassessment; receipt != nil {
		if receipt.UpdatedStatus != c.Status || receipt.Profile != x.snap.Profile || !receipt.LatestAt.After(until) {
			return "refresh provenance does not match this result"
		}
		until = receipt.LatestAt
		coverage = map[string]domain.Coverage{}
		for _, r := range receipt.Collectors {
			if _, exists := coverage[r.ID]; exists || r.ID == "" || r.Version == "" || r.Completed.After(until) {
				return "invalid refresh collector receipt"
			}
			coverage[r.ID] = domain.Coverage{Collector: r.ID, Version: r.Version, Complete: r.Complete, Completed: r.Completed}
		}
	}
	return x.verify(refs, subjects, coverage, until, c.Status == domain.ControlNotApplicable)
}

const maxProofItems = 8192

// EvaluationProblem checks a rule engine's negative evaluation. Some rules
// refer to related resources, so attribution follows each evidence edge.
func (x *ResolutionIndex) EvaluationProblem(ids []string) string {
	if len(ids) == 0 {
		return "the negative evaluation has no attributable evidence"
	}
	return x.verify(ids, nil, x.coverage, x.snap.Completed, true)
}

func (x *ResolutionIndex) verify(ids []string, subjects map[string]bool, coverage map[string]domain.Coverage, until time.Time, allowAbsent bool) string {
	seen := map[string]bool{}
	budget := maxProofItems
	var check func(string, int) string
	check = func(id string, depth int) string {
		budget--
		if budget < 0 || depth > 64 {
			return "the evidence dependency budget was exceeded"
		}
		o := x.obs[id]
		if o == nil || id == "" || o.Key == "" {
			return "missing or ambiguous evidence reference"
		}
		if depth == 0 && subjects != nil && (!subjects[o.Subject] || o.ResourceID != "" && !subjects[o.ResourceID]) {
			return "the evidence belongs to a different resource"
		}
		if ready, exists := seen[id]; exists {
			if !ready {
				return "cyclic evidence cannot establish resolution"
			}
			return ""
		}
		seen[id] = false
		if o.State != domain.Observed && !(allowAbsent && o.State == domain.NotApplicable) || o.ErrorCode != "" ||
			o.ReasonCode != "" && o.ReasonCode != domain.ReasonOK && !(o.State == domain.NotApplicable && o.ReasonCode == domain.ReasonNotApplicable) {
			return "evidence is inconclusive or unavailable"
		}
		if o.OSScope != "" && !strings.EqualFold(o.OSScope, x.snap.Host.OS) ||
			!accepted(o.Integrity, "verified", "valid", "ok") || !accepted(o.Completeness, "complete", "full") || !accepted(o.Freshness, "fresh", "current") {
			return "incompatible, stale or incomplete evidence"
		}
		if !x.snap.Started.IsZero() && o.At.Before(x.snap.Started) || !until.IsZero() && (o.At.IsZero() || o.At.After(until)) {
			return "evidence is outside the collection window"
		}
		if o.Derived || len(o.Evidence) > 0 {
			if len(o.Evidence) == 0 {
				return "missing source of derived evidence"
			}
			for _, ref := range o.Evidence {
				if reason := check(ref, depth+1); reason != "" {
					return reason
				}
			}
		}
		if !o.Derived {
			c, ok := coverage[o.Collector]
			if !ok || !c.Complete || o.Collector == "" {
				return "the " + o.Collector + " collector that supplies this evidence was incomplete"
			}
			if !c.Started.IsZero() && o.At.Before(c.Started) || !c.Completed.IsZero() && o.At.After(c.Completed) {
				return "evidence time does not match its collector"
			}
		}
		seen[id] = true
		return ""
	}
	for _, id := range ids {
		if reason := check(id, 0); reason != "" {
			return reason
		}
	}
	return ""
}

func accepted(value string, valid ...string) bool {
	return value == "" || slices.Contains(valid, strings.ToLower(strings.TrimSpace(value)))
}
