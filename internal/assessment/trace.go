package assessment

import (
	"slices"
	"strconv"

	"github.com/jasonachkar/lasa/internal/domain"
)

// A trace records what a control's own evaluator read and compared, so that an
// explanation is derived from the engine and never from a control's title.

// Stage separates applicability gates from the decision itself.
type Stage string

const (
	StageApplicability Stage = "applicability"
	StageDecision      Stage = "decision"
)

// Read is one observation an evaluator asked for.
type Read struct {
	Stage       Stage
	Key         string
	Observation domain.Observation
	Found       bool
	Conflicts   []string
}

// Predicate is the comparison a rule applies to one observation key.
type Predicate struct {
	Stage Stage
	Key   string
	Op    string // =, !=, >=, <=, between, one_of, none_of, presence
	Want  []string
}

// Trace is the ordered record of one evaluation.
type Trace struct {
	Reads      []Read
	Predicates []Predicate
	// Inventories lists snapshot collections consulted besides observations.
	Inventories []string
	// Status and Reason are what the evaluator returned before policy,
	// assurance and completeness rules were applied by Evaluate.
	Status        domain.ControlStatus
	Reason        string
	NotApplicable string

	stage Stage
}

func (e *EvalContext) read(key string) (domain.Observation, bool) {
	o, ok := e.Obs[key]
	if t := e.trace; t != nil && !slices.ContainsFunc(t.Reads, func(r Read) bool { return r.Stage == t.stage && r.Key == key }) {
		t.Reads = append(t.Reads, Read{Stage: t.stage, Key: key, Observation: o, Found: ok, Conflicts: e.Conflicts[key]})
	}
	return o, ok
}

func (e *EvalContext) inventory(name string) {
	if t := e.trace; t != nil && !slices.Contains(t.Inventories, name) {
		t.Inventories = append(t.Inventories, name)
	}
}

func (e *EvalContext) note(key, op string, want ...string) {
	if t := e.trace; t != nil {
		t.Predicates = append(t.Predicates, Predicate{Stage: t.stage, Key: key, Op: op, Want: want})
	}
}

func compare(key, op string, rule func(*EvalContext) evalOutcome, want ...string) func(*EvalContext) evalOutcome {
	return func(c *EvalContext) evalOutcome {
		c.note(key, op, want...)
		return rule(c)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// Tracer re-runs individual controls over one snapshot. It indexes the
// snapshot once and never mutates it.
type Tracer struct {
	ctx   *EvalContext
	specs map[string]ControlSpec
}

// NewTracer indexes a snapshot for tracing. The snapshot should already be
// sanitized.
func NewTracer(snap *domain.Snapshot, baseline string) *Tracer {
	ctx := newEvalContext(snap, baseline, snap.Completed, 0)
	t := &Tracer{ctx: ctx, specs: map[string]ControlSpec{}}
	for _, s := range CatalogForOS(snap.Host.OS) {
		t.specs[s.ID] = s
	}
	return t
}

// Spec returns the registered rule for this snapshot's platform.
func (t *Tracer) Spec(id string) (ControlSpec, bool) {
	s, ok := t.specs[id]
	return s, ok
}

// Trace runs one control's applicability and evaluation functions.
func (t *Tracer) Trace(id string) (Trace, bool) {
	spec, ok := t.specs[id]
	if !ok {
		return Trace{}, false
	}
	trace := &Trace{stage: StageApplicability}
	ctx := *t.ctx
	ctx.trace, ctx.appEvidence, ctx.appUnknown = trace, nil, nil
	if applies, reason := spec.AppliesToOS(ctx.Snapshot.Host.OS); !applies {
		trace.Status, trace.NotApplicable = domain.ControlNotApplicable, reason
		return *trace, true
	}
	if spec.Applicable != nil {
		applies, reason := spec.Applicable(&ctx)
		if u := ctx.appUnknown; u != nil {
			trace.Status, trace.Reason = u.Status, u.Reason
			return *trace, true
		}
		if !applies {
			trace.Status, trace.NotApplicable = domain.ControlNotApplicable, reason
			return *trace, true
		}
	}
	trace.stage = StageDecision
	out := spec.Evaluate(&ctx)
	trace.Status, trace.Reason = out.Status, out.Reason
	return *trace, true
}
