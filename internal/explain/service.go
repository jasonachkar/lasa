package explain

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	maxFacts      = 24
	maxResources  = 200
	maxValueRunes = 200
)

// Service explains the results of one saved report. It indexes the report once
// and builds each detail when first asked for.
type Service struct {
	snap       domain.Snapshot
	current    map[string]domain.Observation
	historical map[string]domain.Observation
	results    map[string]domain.ControlResult

	tracerOnce sync.Once
	tracer     *assessment.Tracer

	mu    sync.Mutex
	cache map[string]Detail
}

// New indexes a report. The snapshot is sanitized again so that no caller can
// display a value that a current collector would have withheld.
func New(snap domain.Snapshot) *Service {
	s := &Service{
		snap:       domain.SanitizeSnapshot(snap),
		current:    map[string]domain.Observation{},
		historical: map[string]domain.Observation{},
		results:    map[string]domain.ControlResult{},
		cache:      map[string]Detail{},
	}
	for _, o := range s.snap.HistoricalObservations {
		s.historical[o.ID] = o
	}
	for _, o := range s.snap.Observations {
		s.current[o.ID] = o
	}
	for _, r := range s.snap.ControlResults {
		s.results[r.ID] = r
	}
	return s
}

// Results lists the recorded control results in report order.
func (s *Service) Results() []domain.ControlResult { return s.snap.ControlResults }

func (s *Service) platform() string {
	switch os := strings.ToLower(strings.TrimSpace(s.snap.Host.OS)); os {
	case "windows", "darwin":
		return os
	case "macos":
		return "darwin"
	}
	return "linux"
}

func (s *Service) traced(id string) (assessment.ControlSpec, assessment.Trace, bool) {
	s.tracerOnce.Do(func() {
		baseline := ""
		if s.snap.Assessment != nil {
			baseline = s.snap.Assessment.Baseline
		}
		s.tracer = assessment.NewTracer(&s.snap, baseline)
	})
	spec, ok := s.tracer.Spec(id)
	if !ok {
		return assessment.ControlSpec{}, assessment.Trace{}, false
	}
	trace, _ := s.tracer.Trace(id)
	return spec, trace, true
}

// Control explains the recorded result of one control.
func (s *Service) Control(id string) (Detail, bool) {
	r, ok := s.results[id]
	if !ok {
		return Detail{}, false
	}
	s.mu.Lock()
	d, hit := s.cache[id]
	s.mu.Unlock()
	if hit {
		return d, true
	}
	d = s.build(r)
	s.mu.Lock()
	s.cache[id] = d
	s.mu.Unlock()
	return d, true
}

// build assembles the view. current is false when this LASA no longer carries
// the recorded rule version; only saved evidence is shown then.
func (s *Service) build(r domain.ControlResult) Detail {
	spec, trace, known := s.traced(r.ID)
	current := known && spec.Version == r.Version
	d := Detail{
		Subject: r.ID, RuleID: r.ID, RuleVersion: r.Version, Title: r.Title,
		Status: string(r.Status), Severity: r.Severity, Mandatory: r.Mandatory,
		Expected: r.Expected, Observed: s.snap.Completed, References: r.References,
	}
	if s.snap.Assessment != nil {
		d.Baseline = s.snap.Assessment.Baseline
	}
	if !current {
		trace = assessment.Trace{}
		d.Notes = append(d.Notes, "This report was produced by rule version "+r.Version+", which this LASA does not carry. Only the saved evidence is shown.")
	}
	decisive := s.facts(&d, r, trace)
	predicate := decisionPredicate(trace)
	requirement := requirementText(predicate, r.Expected)
	src := s.source(spec, current, r, decisive)
	mech, mapped := mechanismFor(r.Domain)
	d.Resources = resources(r)
	d.Lead = lead(r, src, decisive, requirement, d.Resources)
	d.Steps = steps(s.platform(), r, trace, d, predicate, requirement, current)
	d.Risk = risk(r, spec, current, mech, mapped, src, d)
	d.Risk.Mitigations = s.mitigations(mech)
	d.Fix = fix(r, spec, current, src, decisive, requirement, d)
	d.Recheck = recheck(r.ID)
	d.Strategy = Strategy{
		Evaluation:  evaluationName(spec, known, trace),
		Source:      src.name,
		Mechanism:   mech.name,
		Remediation: src.name,
		Graph:       "decision-path",
	}
	if mech.noPath != "" {
		d.Strategy.Graph = "no-access-path"
	}
	if cause, ok := s.absence(r); ok {
		d.Lead = "Not applicable: " + cause + "."
		d.Steps = []Step{{Text: "Excluded by the collector: " + cause + ".", Evidence: r.Evidence}}
	}
	if apply := overrides[r.ID]; apply != nil && current {
		apply(s, r, &d)
	}
	if d.Graph.Nodes == nil {
		d.Graph = s.graph(r, d, mech)
	}
	return d
}

// facts records the observations the saved result cites, then anything else the
// evaluator read, and returns the observation that decided the result.
func (s *Service) facts(d *Detail, r domain.ControlResult, trace assessment.Trace) *Fact {
	seenID, seenKey := map[string]bool{}, map[string]bool{}
	add := func(o domain.Observation, note string) {
		if seenID[o.ID] || len(d.Facts) >= maxFacts {
			return
		}
		seenID[o.ID], seenKey[o.Key] = true, true
		f := fact(o)
		if note != "" {
			f.Note = strings.TrimSpace(note + " " + f.Note)
		}
		d.Facts = append(d.Facts, f)
	}
	for _, id := range r.Evidence {
		if o, ok := s.current[id]; ok {
			add(o, "")
		} else if o, ok := s.historical[id]; ok {
			add(o, "From the earlier scan (mixed-time evidence).")
		} else {
			d.Notes = append(d.Notes, "Evidence "+short(id)+" is cited by the result but is not in this report.")
		}
	}
	for _, read := range trace.Reads {
		if seenKey[read.Key] || read.Key == "platform.environment" {
			continue
		}
		if read.Found {
			note := ""
			if read.Stage == assessment.StageApplicability {
				note = "Applicability check."
			}
			add(read.Observation, note)
			continue
		}
		seenKey[read.Key] = true
		kind, value := Unavailable, "not collected"
		if len(read.Conflicts) > 0 {
			kind, value = Contradictory, "conflicting observations"
		}
		d.Facts = append(d.Facts, Fact{Key: read.Key, Label: labelOf(read.Key), Value: value, Kind: kind, Layer: "configured"})
	}
	if r.Reassessment != nil {
		d.Notes = append(d.Notes, "This result was reassessed after the original scan; other results in the report are older.")
	}
	// Prefer the key the rule compares, then the first cited observation.
	predicate := decisionPredicate(trace)
	for i := range d.Facts {
		if d.Facts[i].Key == predicate.Key {
			return &d.Facts[i]
		}
	}
	if len(d.Facts) > 0 {
		return &d.Facts[0]
	}
	return nil
}

func fact(o domain.Observation) Fact {
	f := Fact{
		EvidenceID: o.ID, Key: o.Key, Label: labelOf(o.Key), Value: clip(o.Value), Kind: Observed,
		Source: clip(o.Source), Collector: o.Collector, Scope: o.OSScope, At: o.At,
		Note: clip(strings.Join(o.Limitations, " ")),
	}
	switch {
	case o.ReasonCode == domain.ReasonConflictingEvidence:
		f.Kind, f.Value = Contradictory, "conflicting"
	case o.State != domain.Observed && o.State != domain.NotApplicable:
		f.Kind = Unavailable
		reason := string(o.ReasonCode)
		if reason == "" {
			reason = o.ErrorCode
		}
		if reason == "" {
			reason = string(o.State)
		}
		f.Value = "unavailable (" + strings.ToLower(strings.ReplaceAll(reason, "_", " ")) + ")"
	case strings.Contains(f.Note, controlspec.NotConfiguredDefault):
		f.Kind = Default
	case o.Derived:
		f.Kind = Derived
	}
	src := strings.ToLower(o.Source)
	switch {
	case strings.HasPrefix(src, "/proc"), strings.HasPrefix(src, "/sys"), strings.HasPrefix(src, "sysctl"),
		strings.HasPrefix(src, "netlink"), strings.HasPrefix(src, "kernel"), strings.HasPrefix(src, "iphlpapi"):
		f.Layer = "running"
	case strings.Contains(src, "inventory"):
		f.Layer = "inventory"
	default:
		f.Layer = "configured"
	}
	return f
}

func decisionPredicate(trace assessment.Trace) assessment.Predicate {
	for _, p := range trace.Predicates {
		if p.Stage == assessment.StageDecision {
			return p
		}
	}
	return assessment.Predicate{}
}

func requirementText(p assessment.Predicate, expected string) string {
	unit := unitOf(p.Key)
	if unit != "" {
		unit = " " + unit
	}
	want := strings.Join(p.Want, ", ")
	switch p.Op {
	case "=":
		return want + unit
	case "!=":
		return "anything other than " + want
	case ">=":
		return "at least " + want + unit
	case "<=":
		return "at most " + want + unit
	case "between":
		if len(p.Want) == 2 {
			return "between " + p.Want[0] + " and " + p.Want[1] + unit
		}
	case "one_of":
		return "one of " + want
	case "none_of":
		return "none of " + want
	case "presence":
		return "a configured value"
	}
	if _, req, ok := strings.Cut(expected, " = "); ok {
		return req
	}
	return expected
}

func (s *Service) source(spec assessment.ControlSpec, current bool, r domain.ControlResult, decisive *Fact) source {
	setting := ""
	if decisive != nil {
		setting = decisive.Label
	}
	var src source
	if it, ok := v4Items()[r.ID]; ok && current {
		src = v4Source(it)
	}
	if src.name == "" {
		if current {
			src = nativeSource(spec, s.platform(), setting)
		} else {
			src = source{name: "saved_evidence", noun: "The saved evidence", setting: setting, layer: "configured"}
		}
	}
	if src.setting == "" {
		src.setting = r.Title
	}
	if decisive != nil {
		lower := strings.ToLower(decisive.Source)
		if strings.Contains(lower, "/managed preferences/") {
			src.owner = "A management profile (managed preferences). Change it in MDM; a local edit is overridden."
		}
		if src.noun == "" {
			src.noun = decisive.Source
		}
	}
	return src
}

func resources(r domain.ControlResult) Resources {
	var out Resources
	for _, o := range r.ResourceOutcomes {
		switch o.Status {
		case domain.ControlPass:
			out.Pass++
		case domain.ControlFail:
			out.Fail++
		case domain.ControlUnknown, domain.ControlError:
			out.Unknown++
		default:
			out.Other++
		}
		if len(out.Items) >= maxResources {
			out.Omitted++
			out.Truncated = true
			continue
		}
		name := o.ResourceName
		if name == "" {
			name = o.ResourceID
		}
		out.Items = append(out.Items, Resource{ID: o.ResourceID, Type: o.ResourceType, Name: clip(name), Status: string(o.Status), Actual: clip(o.Actual), Reason: clip(o.Reason), Evidence: o.Evidence})
	}
	slices.SortStableFunc(out.Items, func(a, b Resource) int {
		return cmp.Or(cmp.Compare(statusRank(a.Status), statusRank(b.Status)), cmp.Compare(a.Name, b.Name))
	})
	if c := r.ResourceCoverage; c != nil {
		out.Omitted += c.Omitted
		if c.Truncated {
			out.Truncated, out.TruncationReason = true, c.TruncationReason
		}
	}
	// Affected names without outcomes are still listed.
	if len(out.Items) == 0 {
		for i, name := range r.Affected {
			if i >= maxResources {
				out.Omitted++
				out.Truncated = true
				continue
			}
			out.Items = append(out.Items, Resource{ID: name, Name: clip(name), Status: string(r.Status)})
			if r.Status == domain.ControlFail {
				out.Fail++
			}
		}
	}
	return out
}

func statusRank(status string) int {
	switch domain.ControlStatus(status) {
	case domain.ControlFail:
		return 0
	case domain.ControlUnknown, domain.ControlError:
		return 1
	case domain.ControlPass:
		return 2
	}
	return 3
}

func names(items []Resource, status domain.ControlStatus, limit int) string {
	var out []string
	total := 0
	for _, r := range items {
		if r.Status != string(status) {
			continue
		}
		total++
		if len(out) < limit {
			out = append(out, r.Name)
		}
	}
	text := strings.Join(out, ", ")
	if total > len(out) {
		text += " and " + strconv.Itoa(total-len(out)) + " more"
	}
	return text
}

// valuePhrase states the decisive fact the way its source holds it.
func valuePhrase(src source, f *Fact) string {
	setting := src.setting
	if setting == "" {
		setting = f.Label
	}
	value := f.Value
	if unit := unitOf(f.Key); unit != "" {
		value += " " + unit
	}
	where := f.Source
	if where == "" {
		where = src.noun
	}
	switch {
	case f.Kind == Default:
		return setting + " is not set, and the documented default " + value + " applies"
	case strings.HasSuffix(f.Key, "_count"):
		return "LASA counted " + value + " for " + f.Label + " (" + where + ")"
	case f.Value == domain.PresenceAbsent:
		return "No nonempty " + setting + " setting was found in " + where
	case f.Value == domain.PresenceConfigured:
		return "A nonempty " + setting + " setting is present in " + where
	}
	return setting + " is " + value + " (" + where + ")"
}

func lead(r domain.ControlResult, src source, decisive *Fact, requirement string, res Resources) string {
	reason := strings.TrimSuffix(clip(r.Reason), ".")
	switch r.Status {
	case domain.ControlNotApplicable:
		return "Not applicable: " + reason + "."
	case domain.ControlNotAssessed:
		return "Not assessed: " + reason + "."
	case domain.ControlUnknown, domain.ControlError:
		text := "Not decided. "
		if res.Unknown > 0 && len(res.Items) > 1 {
			text += "Unresolved: " + names(res.Items, domain.ControlUnknown, 4) + ". "
		}
		if decisive != nil && (decisive.Kind == Unavailable || decisive.Kind == Contradictory) {
			return text + "LASA needs " + src.setting + ", which is " + decisive.Value + "."
		}
		if decisive != nil {
			return text + valuePhrase(src, decisive) + ", but " + reason + "."
		}
		return text + reason + "."
	}
	if decisive == nil {
		return reason + ". This result cites no observation."
	}
	if r.Status == domain.ControlPass {
		text := valuePhrase(src, decisive) + ", which meets the requirement of " + requirement + "."
		if res.Pass > 1 {
			text = "All " + plural(res.Pass, "checked resource") + " meet the requirement of " + requirement + "."
		}
		return text + " No change is needed."
	}
	if len(res.Items) > 1 {
		text := plural(res.Fail, "resource") + " of " + strconv.Itoa(res.Pass+res.Fail+res.Unknown+res.Other) + " fail: " + names(res.Items, domain.ControlFail, 4) + ". Required: " + requirement + "."
		if res.Pass > 0 {
			text += " Already meeting it: " + names(res.Items, domain.ControlPass, 4) + "."
		}
		if res.Unknown > 0 {
			text += " Not established: " + names(res.Items, domain.ControlUnknown, 4) + "."
		}
		return text
	}
	return valuePhrase(src, decisive) + ". This rule requires " + requirement + "."
}

func steps(platform string, r domain.ControlResult, trace assessment.Trace, d Detail, p assessment.Predicate, requirement string, current bool) []Step {
	var out []Step
	applicability := false
	byKey := map[string]Fact{}
	for _, f := range d.Facts {
		if _, ok := byKey[f.Key]; !ok {
			byKey[f.Key] = f
		}
	}
	for _, read := range trace.Reads {
		if read.Stage != assessment.StageApplicability || read.Key == "platform.environment" {
			continue
		}
		applicability = true
		f, ok := byKey[read.Key]
		if !ok {
			out = append(out, Step{Text: "Applicability: " + labelOf(read.Key) + " was not collected."})
			continue
		}
		out = append(out, Step{Text: "Applicability: " + f.Label + " = " + f.Value + ".", Evidence: ids(f)})
	}
	if current && !applicability {
		out = append(out, Step{Text: "Applicability: this rule has no presence condition on this " + platformName(platform) + " host."})
	}
	switch r.Status {
	case domain.ControlNotApplicable:
		return append(out, Step{Text: "Excluded as not applicable: " + clip(r.Reason) + ".", Evidence: r.Evidence})
	case domain.ControlNotAssessed:
		return append(out, Step{Text: "Not evaluated: " + clip(r.Reason) + ".", Evidence: r.Evidence})
	}
	for _, f := range d.Facts {
		if strings.HasPrefix(f.Note, "Applicability check.") {
			continue
		}
		text := "Read " + f.Key + " = " + f.Value
		if f.Source != "" {
			text += " from " + f.Source
		}
		text += " (" + string(f.Kind) + ", " + f.Layer + " state)."
		if f.Note != "" {
			text += " " + f.Note
		}
		out = append(out, Step{Text: text, Evidence: ids(f)})
	}
	for _, name := range trace.Inventories {
		out = append(out, Step{Text: "Examined the collected " + strings.ReplaceAll(name, "_", " ") + " inventory.", Evidence: r.Evidence})
	}
	for _, res := range d.Resources.Items {
		if len(d.Resources.Items) > 1 || res.Status != string(r.Status) {
			text := res.Name + ": " + res.Status
			if res.Actual != "" {
				text += ", observed " + res.Actual
			}
			if res.Reason != "" {
				text += ". " + res.Reason
			}
			out = append(out, Step{Text: text, Evidence: res.Evidence})
		}
		if len(out) > 40 {
			break
		}
	}
	if len(d.Resources.Items) > 1 {
		out = append(out, Step{Text: "Totals: " + strconv.Itoa(d.Resources.Pass) + " pass, " + strconv.Itoa(d.Resources.Fail) + " fail, " + strconv.Itoa(d.Resources.Unknown) + " unknown. Any failing resource fails the rule; an unresolved one prevents a pass."})
	}
	if d.Resources.Truncated {
		out = append(out, Step{Text: "Truncated: " + strconv.Itoa(d.Resources.Omitted) + " resources are not listed. They are not counted as passing. " + d.Resources.TruncationReason})
	}
	compare := "Compare: the rule requires " + requirement + "."
	if p.Key != "" {
		compare = "Compare: " + p.Key + " must be " + requirement + "."
	}
	compare += " Recorded result: " + string(r.Status) + "."
	out = append(out, Step{Text: compare, Evidence: r.Evidence})
	if current && trace.Status != "" && trace.Status != r.Status {
		out = append(out, Step{Text: "The setting alone evaluated to " + string(trace.Status) + ". Policy, assurance or completeness rules recorded " + string(r.Status) + ": " + clip(r.Reason) + "."})
	}
	return out
}

func ids(f Fact) []string {
	if f.EvidenceID == "" {
		return nil
	}
	return []string{f.EvidenceID}
}

func platformName(p string) string {
	switch p {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	}
	return "Linux"
}

func risk(r domain.ControlResult, spec assessment.ControlSpec, current bool, mech mechanism, mapped bool, src source, d Detail) Risk {
	out := Risk{Access: mech.access, Weakened: mech.weakened, Target: mech.target}
	if !mapped {
		out = Risk{Weakened: r.Title}
	}
	if len(d.Resources.Items) > 0 {
		if failing := names(d.Resources.Items, domain.ControlFail, 4); failing != "" {
			out.Target += " Failing here: " + failing + "."
		}
	}
	impact := clip(r.Impact)
	if current {
		impact = spec.Impact
		if _, ok := v4Items()[r.ID]; ok && strings.HasPrefix(impact, "Missing ") {
			impact = mech.consequence
		}
	}
	switch r.Status {
	case domain.ControlPass:
		out.Access = ""
		out.Weakened = "Protected: " + mech.weakened
		out.Consequence = "This rule's condition does not arise while " + src.setting + " stays as observed. It says nothing about other controls."
	case domain.ControlNotApplicable, domain.ControlNotAssessed:
		out = Risk{}
	default:
		out.Consequence = impact
		if r.Status != domain.ControlFail && impact != "" {
			out.Consequence = "Only if the requirement turns out to be unmet: " + impact
		}
		if current {
			out.Conditions = append(out.Conditions, spec.Limitations...)
		} else {
			out.Conditions = append(out.Conditions, r.Limitations...)
		}
	}
	for _, f := range d.Facts {
		if f.Kind != Unavailable && f.Kind != Contradictory {
			continue
		}
		effect := "The rule could not be decided for this setting."
		if r.Status == domain.ControlFail {
			effect = "Other evidence already establishes the failure; this part is still unverified."
		}
		missing := f.Key + " is " + f.Value
		if f.Note != "" {
			missing += ". " + f.Note
		}
		out.Unknowns = append(out.Unknowns, Gap{Missing: missing, Effect: effect, Resolve: resolve(string(r.ReasonCode), f, src)})
	}
	if (r.Status == domain.ControlUnknown || r.Status == domain.ControlError) && len(out.Unknowns) == 0 {
		out.Unknowns = append(out.Unknowns, Gap{Missing: clip(r.Reason), Effect: "The rule could not be decided.", Resolve: resolve(string(r.ReasonCode), Fact{}, src)})
	}
	if r.Status == domain.ControlFail && mech.unverified != "" {
		out.Unknowns = append(out.Unknowns, Gap{Missing: mech.unverified, Effect: "The consequence above is a possibility, not something LASA observed.", Resolve: "Confirm who has the required access before ranking this above other work."})
	}
	return out
}

func resolve(code string, f Fact, src source) string {
	where := f.Source
	if where == "" {
		where = src.noun
	}
	note := strings.ToLower(f.Note)
	if strings.Contains(note, "disagree") {
		code = string(domain.ReasonConflictingEvidence)
	}
	switch domain.ReasonCode(code) {
	case domain.ReasonPermissionDenied:
		return "Rescan with read access to " + where + ", or have its owner confirm the value. On macOS a privacy block needs Full Disk Access for the terminal."
	case domain.ReasonConflictingEvidence:
		return "Find which of the listed sources the system actually uses, remove or align the other, then rescan."
	case domain.ReasonNotConfigured:
		return "Set the value explicitly in the governing source, or confirm the documented default for this exact build."
	case domain.ReasonStaleEvidence:
		return "Collect a fresh scan and reassess."
	case domain.ReasonBudgetExhausted:
		return "Enumeration stopped at its limit. Narrow the inventory or review the remaining items directly."
	case domain.ReasonParseError:
		return "Inspect " + where + " for malformed content, correct it and rescan."
	case domain.ReasonUnsupportedPlatform, domain.ReasonUnsupportedKernel, domain.ReasonAPIUnavailable:
		return "This collector cannot read the setting on this system. Confirm it with the platform's own tools and record the result outside LASA."
	}
	if len(src.check) > 0 {
		return "Run the read-only check below, then rescan."
	}
	return "Review the setting with the platform's own tools, then rescan."
}

func (s *Service) mitigations(m mechanism) []string {
	var out []string
	name := ""
	for k, v := range mechanisms {
		if v.name == m.name {
			name = k
			break
		}
	}
	for _, mit := range mitigations[name] {
		for _, o := range s.snap.Observations {
			if o.Key == mit.key && o.State == domain.Observed && strings.EqualFold(o.Value, mit.value) && (o.Subject == "" || o.Subject == s.snap.Host.ID) {
				out = append(out, mit.text+" LASA did not determine whether it blocks this case.")
				break
			}
		}
	}
	return out
}

func fix(r domain.ControlResult, spec assessment.ControlSpec, current bool, src source, decisive *Fact, requirement string, d Detail) Fix {
	out := Fix{Check: src.check, Confirm: src.confirm, Owner: src.owner, Privilege: src.privilege, Target: src.target}
	if len(out.Check) == 0 {
		out.Check, out.Manual = readOnly(spec, current, src, decisive)
	}
	verify := func() []string {
		lines := append(append([]string(nil), out.Check...), out.Manual...)
		return append(lines, "Expected: "+src.setting+" is "+requirement+".")
	}
	switch r.Status {
	case domain.ControlFail:
		if current {
			out.Change = []string{spec.Remediation}
		} else {
			out.Change = []string{clip(r.Remediation)}
		}
		out.Effects, out.Backup, out.Reload, out.Rollback = src.effects, src.backup, src.reload, src.rollback
		if decisive != nil && decisive.Kind == Observed {
			out.Rollback += " Recorded prior value: " + src.setting + " = " + decisive.Value + "."
		}
		out.Verify = verify()
	case domain.ControlUnknown, domain.ControlError:
		out.Change = []string{"Do not change anything yet. Establish the missing fact first."}
		if len(d.Risk.Unknowns) > 0 {
			out.Change = append(out.Change, d.Risk.Unknowns[0].Resolve)
		}
		out.Verify = []string{"After the fact is available, rescan. The result should become PASS or FAIL with cited evidence."}
	case domain.ControlPass:
		out.Verify = verify()
		out.Target = ""
		out.Check, out.Manual = nil, nil
	case domain.ControlNotApplicable:
		return Fix{Verify: []string{"If the applicability reason no longer holds (for example the software is installed), rescan."}}
	case domain.ControlNotAssessed:
		return Fix{Verify: []string{"Remove or expire the exclusion in the policy file if this control should be assessed."}}
	}
	return out
}

// readOnly gives a check for a rule whose registry entry holds no command. A
// command is built only from the rule's own key; a recorded source is named in
// prose and never turned into one.
func readOnly(spec assessment.ControlSpec, current bool, src source, decisive *Fact) (commands, manual []string) {
	if decisive != nil && current {
		key, sysctl := strings.CutPrefix(decisive.Key, "macos.sysctl.")
		if !sysctl && strings.HasPrefix(decisive.Source, "/proc/sys/") {
			key, sysctl = decisive.Key, true
		}
		if sysctl && registryKey(key) {
			return []string{"sysctl " + key}, nil
		}
	}
	label := src.setting
	if decisive != nil && decisive.Label != "" {
		label = decisive.Label
	}
	if decisive != nil && decisive.Source != "" {
		return nil, []string{"Without editing it, inspect the location LASA read for " + label + ": " + decisive.Source}
	}
	return nil, []string{"Review " + label + " with the platform's own tools without changing it, then rescan so LASA can record where it is set."}
}

func registryKey(key string) bool {
	return key != "" && strings.IndexFunc(key, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')
	}) < 0 && !strings.HasPrefix(key, "-")
}

func recheck(id string) []string {
	return []string{
		"lasa reassess --from host.json --controls " + id + " --output refreshed.json",
		"lasa diff host.json refreshed.json",
		"Use the same host and baseline, keep host.json, and confirm the cited evidence changed. A missing result or a changed scope does not verify a fix.",
	}
}

func evaluationName(spec assessment.ControlSpec, known bool, trace assessment.Trace) string {
	if !known {
		return "saved-result"
	}
	var keys []string
	for _, p := range trace.Predicates {
		if p.Stage == assessment.StageDecision {
			keys = append(keys, p.Key+" "+p.Op+" "+strings.Join(p.Want, ","))
		}
	}
	if len(keys) == 0 {
		return "custom:" + spec.Expected
	}
	return strings.Join(keys, "; ")
}

func clip(s string) string {
	runes := []rune(s)
	if len(runes) <= maxValueRunes*4 && len(runes) > maxValueRunes && !strings.Contains(s, " ") {
		return string(runes[:maxValueRunes]) + "…"
	}
	if len(runes) > maxValueRunes*4 {
		return string(runes[:maxValueRunes*4]) + "…"
	}
	return s
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// stamp formats an observation time, or "" when unknown.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
