package explain

import (
	"slices"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	maxGraphNodes     = 24
	maxGraphEdges     = 32
	maxGraphDepth     = 2
	maxGraphResources = 6
)

type builder struct {
	g     Graph
	nodes map[string]bool
	edges map[string]bool
}

func newBuilder() *builder { return &builder{nodes: map[string]bool{}, edges: map[string]bool{}} }

func (b *builder) node(id, label string) string {
	if !b.nodes[id] {
		if len(b.g.Nodes) >= maxGraphNodes {
			b.g.Truncated = true
			return ""
		}
		b.nodes[id] = true
		b.g.Nodes = append(b.g.Nodes, Node{ID: id, Label: clip(label)})
	}
	return id
}

func (b *builder) edge(e Edge) {
	if e.From == "" || e.To == "" {
		return
	}
	key := e.From + "\x00" + e.Verb + "\x00" + e.To
	if b.edges[key] {
		return
	}
	if len(b.g.Edges) >= maxGraphEdges {
		b.g.Truncated = true
		return
	}
	b.edges[key] = true
	e.Reason = clip(e.Reason)
	b.g.Edges = append(b.g.Edges, e)
}

// graph draws the decision for one result: the recorded source, the requirement
// it does or does not meet, and only as far beyond that as the evidence allows.
func (s *Service) graph(r domain.ControlResult, d Detail, mech mechanism) Graph {
	b := newBuilder()
	switch r.Status {
	case domain.ControlNotApplicable:
		b.g.NoPath = "No path: the rule does not apply. " + clip(r.Reason)
		return b.g
	case domain.ControlNotAssessed:
		b.g.NoPath = "No path: the control was not assessed. " + clip(r.Reason)
		return b.g
	}
	var facts []Fact
	for _, f := range d.Facts {
		if !strings.HasPrefix(f.Note, "Applicability check.") {
			facts = append(facts, f)
		}
	}
	rule := b.node("rule", "Requirement: "+r.ID+" v"+r.Version+" — "+r.Title)

	chain := func(key, label, value, source string, evidence []string, status string, kind Kind) {
		setting := b.node("setting:"+key, label+" = "+value)
		if source != "" {
			from := b.node("source:"+source, source)
			state := EdgeObserved
			switch kind {
			case Derived, Default:
				state = EdgeDerived
			case Unavailable, Contradictory:
				state = EdgeUnknown
			}
			verb := "records"
			if state == EdgeUnknown {
				verb = "does not establish"
			}
			b.edge(Edge{From: from, To: setting, Verb: verb, State: state, Reason: "Read by the scan.", Evidence: evidence, Basis: string(kind) + " evidence"})
		}
		switch domain.ControlStatus(status) {
		case domain.ControlFail:
			b.edge(Edge{From: setting, To: rule, Verb: "does not meet", State: EdgeDerived, Reason: "The rule compares this value and finds it unmet.", Evidence: evidence, Basis: "rule evaluation"})
		case domain.ControlPass:
			b.edge(Edge{From: setting, To: rule, Verb: "meets", State: EdgeDerived, Reason: "This branch ends here.", Evidence: evidence, Basis: "rule evaluation"})
		default:
			b.edge(Edge{From: setting, To: rule, Verb: "cannot be compared with", State: EdgeUnknown, Reason: "A required fact is missing or contradictory.", Evidence: evidence, Basis: "rule evaluation"})
		}
	}

	if len(d.Resources.Items) > 1 {
		shown := d.Resources.Items
		if len(shown) > maxGraphResources {
			shown, b.g.Truncated = shown[:maxGraphResources], true
		}
		for _, res := range shown {
			source, value, kind := "", res.Actual, Observed
			for _, f := range facts {
				if slices.Contains(res.Evidence, f.EvidenceID) {
					source, value, kind = f.Source, f.Value, f.Kind
					break
				}
			}
			if value == "" {
				value = strings.ToLower(res.Status)
			}
			chain(res.ID+":"+res.Name, res.Name, value, source, res.Evidence, res.Status, kind)
		}
	} else {
		limit := 3
		for i, f := range facts {
			if i >= limit {
				b.g.Truncated = true
				break
			}
			chain(f.Key, f.Key, f.Value, f.Source, ids(f), string(r.Status), f.Kind)
		}
		if len(facts) == 0 {
			b.edge(Edge{From: b.node("setting:none", "No observation recorded"), To: rule, Verb: "cannot be compared with", State: EdgeUnknown, Reason: clip(r.Reason), Basis: "no evidence"})
		}
	}

	switch r.Status {
	case domain.ControlFail:
		switch {
		case mech.noPath != "":
			b.g.NoPath = mech.noPath
			b.edge(Edge{From: rule, To: b.node("boundary", "Further access not established"), Verb: "stops at", State: EdgeUnknown, Reason: mech.noPath, Basis: "limit of this rule"})
		case mech.name != "":
			weak := b.node("weakened", "Weakened: "+mech.weakened)
			b.edge(Edge{From: rule, To: weak, Verb: "leaves weaker", State: EdgeDerived, Reason: "That protection is what the unmet requirement provides.", Evidence: r.Evidence, Basis: "rule definition"})
			b.edge(Edge{From: weak, To: b.node("target", "At stake: "+mech.target), Verb: "could expose", State: EdgeConditional, Reason: "Needs: " + mech.access + " " + mech.unverified, Basis: "not tested"})
		default:
			b.g.NoPath = "This report's rule has no reviewed access model, so only the decision is shown."
		}
	case domain.ControlPass:
		if mech.name != "" && mech.noPath == "" {
			b.edge(Edge{From: rule, To: b.node("target", mech.target), Verb: "blocks this rule's condition for", State: EdgeBlocked, Reason: "The requirement is met. Other weaknesses are outside this rule.", Evidence: r.Evidence, Basis: "rule evaluation"})
		}
	default:
		b.g.NoPath = "Further access cannot be established until the missing fact is known."
		b.edge(Edge{From: rule, To: b.node("boundary", "Further access not established"), Verb: "stops at", State: EdgeUnknown, Reason: b.g.NoPath, Basis: "missing evidence"})
	}
	s.related(b, r)
	return b.g
}

// related adds recorded host graph edges that share evidence or a resource with
// this result. It walks at most maxGraphDepth steps and never revisits a node.
func (s *Service) related(b *builder, r domain.ControlResult) {
	evidence := map[string]bool{}
	for _, id := range r.Evidence {
		evidence[id] = true
	}
	start := map[string]bool{}
	for _, o := range r.ResourceOutcomes {
		if o.Status == domain.ControlFail && o.ResourceID != s.snap.Host.ID {
			start[o.ResourceID] = true
		}
	}
	for _, e := range s.snap.Graph.Edges {
		if slices.ContainsFunc(e.Evidence, func(id string) bool { return evidence[id] }) {
			start[e.From] = true
		}
	}
	if len(start) == 0 {
		return
	}
	labels := map[string]string{}
	for _, n := range s.snap.Graph.Nodes {
		labels[n.ID] = n.Label
	}
	name := func(id string) string {
		if labels[id] != "" {
			return labels[id]
		}
		return "unlabeled " + short(id)
	}
	edges := slices.Clone(s.snap.Graph.Edges)
	slices.SortFunc(edges, func(a, c domain.Edge) int {
		return strings.Compare(a.From+"\x00"+a.Type+"\x00"+a.To, c.From+"\x00"+c.Type+"\x00"+c.To)
	})
	visited := map[string]bool{}
	frontier := start
	for depth := 0; depth < maxGraphDepth && len(frontier) > 0; depth++ {
		next := map[string]bool{}
		for _, e := range edges {
			if !frontier[e.From] || len(e.Evidence) == 0 {
				continue
			}
			state := EdgeObserved
			switch e.Derivation {
			case "derived":
				state = EdgeDerived
			case "conditional":
				state = EdgeConditional
			case "unknown":
				state = EdgeUnknown
			}
			b.edge(Edge{From: b.node("graph:"+e.From, name(e.From)), To: b.node("graph:"+e.To, name(e.To)), Verb: strings.ReplaceAll(e.Type, "_", " "), State: state, Reason: "Recorded host relationship (depth " + strconv.Itoa(depth+1) + ").", Evidence: e.Evidence, Basis: "scan graph"})
			if !visited[e.To] {
				next[e.To] = true
			}
		}
		for id := range frontier {
			visited[id] = true
		}
		frontier = next
	}
}
