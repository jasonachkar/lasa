package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	maxGraphEdgesDisplay = 12
	maxGraphNodesDisplay = 16
	maxGraphDepth        = 3
)

// RenderAttackPath renders an evidence-backed conditional attack-path diagram
// for a single finding using the snapshot's graph and observations.
func RenderAttackPath(s domain.Snapshot, f domain.Finding, options TerminalOptions) []byte {
	t := newTheme(options)
	v := newView(s)
	return []byte(t.renderAttackPath(s, v, f, t.width) + "\n")
}

func (t uiTheme) renderAttackPath(s domain.Snapshot, v view, f domain.Finding, width int) string {
	if width <= 0 {
		width = t.width
	}
	innerW := width
	if !t.plain {
		innerW = max(24, width-4)
	}

	nodesByID := make(map[string]domain.Node, len(s.Graph.Nodes))
	for _, n := range s.Graph.Nodes {
		nodesByID[n.ID] = n
	}
	obsByID := make(map[string]domain.Observation, len(s.Observations))
	for _, o := range s.Observations {
		obsByID[o.ID] = o
	}

	// Build bounded finding-specific edge set from f.Path.Edges, falling back to
	// direct graph edges touching f.Subject if f.Path.Edges is empty.
	rawEdges := f.Path.Edges
	if len(rawEdges) == 0 {
		for _, e := range s.Graph.Edges {
			if e.From == f.Subject || e.To == f.Subject {
				rawEdges = append(rawEdges, e)
			}
		}
	}
	// Deduplicate and sort edges deterministically.
	edgeSeen := map[string]bool{}
	var edges []domain.Edge
	for _, e := range rawEdges {
		key := e.From + "\x00" + e.Type + "\x00" + e.To
		if !edgeSeen[key] {
			edgeSeen[key] = true
			edges = append(edges, e)
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.To < b.To
	})

	nodeLabel := func(id string) string {
		if n, ok := nodesByID[id]; ok {
			lbl := strings.TrimSpace(n.Label)
			kind := strings.TrimSpace(n.Kind)
			if lbl == "" {
				lbl = fmt.Sprintf("[unlabeled %s]", short(id))
			}
			if kind != "" {
				return fmt.Sprintf("[%s] %s", Safe(kind), Safe(lbl))
			}
			return Safe(lbl)
		}
		if id == f.Subject {
			return Safe(v.subject(f))
		}
		return fmt.Sprintf("[unknown node %s]", short(id))
	}

	// Categorize finding observations into directly observed, deduced, and unknown.
	var observedFacts, deducedFacts, unknownFacts []domain.Observation
	for _, id := range f.Evidence {
		o, ok := obsByID[id]
		if !ok {
			continue
		}
		switch {
		case o.State == domain.Unknown:
			unknownFacts = append(unknownFacts, o)
		case o.Derived:
			deducedFacts = append(deducedFacts, o)
		case o.State == domain.Observed:
			observedFacts = append(observedFacts, o)
		}
	}

	var lines []string
	g := t.glyphs

	// Root subject node
	subjectHeader := nodeLabel(f.Subject)
	if subjectHeader == "" {
		subjectHeader = "[unknown subject]"
	}
	lines = append(lines, t.styled(t.passFg, true, g.Observed+" OBSERVED SUBJECT")+"  "+t.styled(t.text, true, wrapFirstLine(subjectHeader, max(16, innerW-20))))
	if extra := wrapContinuation(subjectHeader, max(16, innerW-20)); len(extra) > 0 {
		for _, el := range extra {
			lines = append(lines, "    "+t.styled(t.text, true, el))
		}
	}

	// Build adjacency list from bounded edges so we can render branched paths and detect cycles.
	outEdges := map[string][]domain.Edge{}
	inEdges := map[string][]domain.Edge{}
	for _, e := range edges {
		outEdges[e.From] = append(outEdges[e.From], e)
		inEdges[e.To] = append(inEdges[e.To], e)
	}

	renderedEdges := 0
	truncatedEdges := 0
	visitedNodes := map[string]bool{f.Subject: true}
	nodeCount := 1

	// Classify edge as OBSERVED or DEDUCED based on its supporting observations.
	edgeKind := func(e domain.Edge) (sym, arrow, tag string, isDeduced bool) {
		for _, id := range e.Evidence {
			if o, ok := obsByID[id]; ok && o.Derived {
				return g.Deduced, g.DeducedArrow, "DEDUCED", true
			}
		}
		return g.Observed, g.Arrow, "OBSERVED", false
	}

	var walk func(nodeID, prefix string, depth int, activePath map[string]bool)
	walk = func(nodeID, prefix string, depth int, activePath map[string]bool) {
		if depth >= maxGraphDepth {
			return
		}
		outgoing := outEdges[nodeID]
		// For the root subject, also include incoming edges pointing to subject (e.g. process -> file)
		type directed struct {
			edge     domain.Edge
			neighbor string
			incoming bool
		}
		var neighbors []directed
		for _, e := range outgoing {
			neighbors = append(neighbors, directed{edge: e, neighbor: e.To, incoming: false})
		}
		if nodeID == f.Subject {
			for _, e := range inEdges[nodeID] {
				if e.From != nodeID {
					neighbors = append(neighbors, directed{edge: e, neighbor: e.From, incoming: true})
				}
			}
		}
		for i, nb := range neighbors {
			if renderedEdges >= maxGraphEdgesDisplay || nodeCount >= maxGraphNodesDisplay {
				truncatedEdges += len(neighbors) - i
				return
			}
			renderedEdges++
			isLast := i == len(neighbors)-1
			branch := g.TreeMid
			nextPrefix := prefix + g.TreePipe
			if isLast {
				branch = g.TreeEnd
				nextPrefix = prefix + "   "
			}
			sym, arrow, _, isDeduced := edgeKind(nb.edge)
			edgeCol := t.passFg
			if isDeduced {
				edgeCol = t.brandSub
			}
			relLabel := Safe(nb.edge.Type)
			if relLabel == "" {
				relLabel = "RELATED_TO"
			}
			if nb.incoming {
				relLabel = "<- " + relLabel
			}
			targetText := nodeLabel(nb.neighbor)
			cycleNote := ""
			if activePath[nb.neighbor] {
				cycleNote = " (cycle)"
			}
			edgeStr := t.styled(edgeCol, true, sym+" "+relLabel+" "+arrow)
			entryText := targetText + cycleNote
			avail := max(14, innerW-len(prefix)-len(branch)-len(relLabel)-8)
			wrapped := wrapLines(entryText, avail)
			if len(wrapped) == 0 {
				wrapped = []string{entryText}
			}
			lines = append(lines, t.styled(t.border, false, prefix+branch)+edgeStr+" "+t.styled(t.text, false, wrapped[0]))
			for _, cont := range wrapped[1:] {
				lines = append(lines, t.styled(t.border, false, nextPrefix)+"  "+t.styled(t.text, false, cont))
			}

			if !activePath[nb.neighbor] && !visitedNodes[nb.neighbor] && !nb.incoming {
				visitedNodes[nb.neighbor] = true
				nodeCount++
				activePath[nb.neighbor] = true
				walk(nb.neighbor, nextPrefix, depth+1, activePath)
				delete(activePath, nb.neighbor)
			}
		}
	}

	activePath := map[string]bool{f.Subject: true}
	walk(f.Subject, "  ", 0, activePath)

	// Disconnected graph / additional edges not directly connected to subject
	if renderedEdges == 0 && len(edges) > 0 {
		for i, e := range edges {
			if i >= maxGraphEdgesDisplay {
				truncatedEdges += len(edges) - i
				break
			}
			renderedEdges++
			sym, arrow, _, isDeduced := edgeKind(e)
			edgeCol := t.passFg
			if isDeduced {
				edgeCol = t.brandSub
			}
			desc := fmt.Sprintf("%s %s %s %s", nodeLabel(e.From), Safe(e.Type), arrow, nodeLabel(e.To))
			for li, wl := range wrapLines(desc, max(16, innerW-6)) {
				p := "  " + t.styled(edgeCol, true, sym) + " "
				if li > 0 {
					p = "    "
				}
				lines = append(lines, p+t.styled(t.text, false, wl))
			}
		}
	}

	if renderedEdges == 0 {
		lines = append(lines, "  "+t.styled(t.muted, false, g.TreeEnd+"(no connected graph edges recorded; evaluated from direct subject observations)"))
	}
	if truncatedEdges > 0 {
		lines = append(lines, "  "+t.styled(t.muted, false, fmt.Sprintf("... +%d additional graph relationships omitted (bounded preview)", truncatedEdges)))
	}

	// Evidence-supported deductions (when present)
	if len(deducedFacts) > 0 {
		shown := deducedFacts[:min(4, len(deducedFacts))]
		for _, o := range shown {
			text := fmt.Sprintf("%s = %s", Safe(o.Key), Safe(o.Value))
			for li, wl := range wrapLines(text, max(16, innerW-16)) {
				if li == 0 {
					lines = append(lines, "  "+t.styled(t.brandSub, true, g.Deduced+" DEDUCED")+"     "+t.styled(t.text, false, wl))
				} else {
					lines = append(lines, "               "+t.styled(t.text, false, wl))
				}
			}
		}
		if len(deducedFacts) > len(shown) {
			lines = append(lines, "               "+t.styled(t.muted, false, fmt.Sprintf("+%d more deduced facts", len(deducedFacts)-len(shown))))
		}
	}

	// Required prerequisites (REQUIRES)
	prereqs := f.Path.EntryConditions
	if len(prereqs) == 0 {
		prereqs = f.Prerequisites
	}
	for _, req := range prereqs {
		for li, wl := range wrapLines(Safe(req), max(16, innerW-16)) {
			if li == 0 {
				lines = append(lines, "  "+t.styled(t.warnFg, true, g.Requires+" REQUIRES")+"    "+t.styled(t.text, false, wl))
			} else {
				lines = append(lines, "               "+t.styled(t.text, false, wl))
			}
		}
	}

	// Conditional risk step (CONDITIONAL)
	condStep := strings.TrimSpace(f.Path.ConditionalStep)
	if condStep == "" {
		condStep = "Conditional scenario: further compromise or access prerequisites are not established."
	}
	for li, wl := range wrapLines(Safe(condStep), max(16, innerW-18)) {
		if li == 0 {
			lines = append(lines, "  "+t.styled(t.highFg, true, g.Conditional+" CONDITIONAL")+" "+t.styled(t.highFg, false, g.CondArrow)+" "+t.styled(t.text, false, wl))
		} else {
			lines = append(lines, "                  "+t.styled(t.text, false, wl))
		}
	}

	// Potential impact (IMPACT)
	impact := strings.TrimSpace(f.Path.PotentialImpact)
	if impact != "" {
		for li, wl := range wrapLines(Safe(impact), max(16, innerW-16)) {
			if li == 0 {
				lines = append(lines, "  "+t.styled(t.failFg, true, g.Impact+" IMPACT")+"      "+t.styled(t.text, false, wl))
			} else {
				lines = append(lines, "               "+t.styled(t.text, false, wl))
			}
		}
	}

	// Unknown relationships / uncertainties (UNKNOWN)
	var unknowns []string
	for _, o := range unknownFacts {
		unknowns = append(unknowns, fmt.Sprintf("%s is unknown (%s)", Safe(o.Key), Safe(o.Source)))
	}
	uncertainties := f.Path.Uncertainties
	if len(uncertainties) == 0 {
		uncertainties = f.Warnings
	}
	for _, u := range uncertainties {
		unknowns = append(unknowns, Safe(u))
	}
	if len(unknowns) == 0 && len(observedFacts) == 0 && len(deducedFacts) == 0 {
		unknowns = append(unknowns, "No supporting observations recorded in this report.")
	}
	shownUnknowns := unknowns[:min(4, len(unknowns))]
	for _, u := range shownUnknowns {
		for li, wl := range wrapLines(u, max(16, innerW-16)) {
			if li == 0 {
				lines = append(lines, "  "+t.styled(t.muted, true, g.Unknown+" UNKNOWN")+"     "+t.styled(t.muted, false, wl))
			} else {
				lines = append(lines, "               "+t.styled(t.muted, false, wl))
			}
		}
	}
	if len(unknowns) > len(shownUnknowns) {
		lines = append(lines, "               "+t.styled(t.dim, false, fmt.Sprintf("+%d additional caveats", len(unknowns)-len(shownUnknowns))))
	}

	// Legend
	lines = append(lines, "")
	legendParts := []string{
		t.styled(t.passFg, true, g.Observed) + " Observed",
		t.styled(t.brandSub, true, g.Deduced) + " Deduced",
		t.styled(t.warnFg, true, g.Requires) + " Requires",
		t.styled(t.highFg, true, g.Conditional) + " Conditional",
		t.styled(t.muted, true, g.Unknown) + " Unknown",
		t.styled(t.failFg, true, g.Impact) + " Potential impact",
	}
	if innerW >= 82 {
		lines = append(lines, t.styled(t.dim, false, "Legend: ")+strings.Join(legendParts, t.styled(t.dim, false, "  "+g.Dot+"  ")))
	} else {
		lines = append(lines, t.styled(t.dim, false, "Legend: ")+strings.Join(legendParts[:3], "  "))
		lines = append(lines, "        "+strings.Join(legendParts[3:], "  "))
	}

	body := strings.Join(lines, "\n")
	if t.plain {
		return "ATTACK PATH (CONDITIONAL)\n" + body
	}
	return t.renderPanel("Conditional Attack Path", "Evidence-backed · exploitation not proven", body, width, t.border)
}

func wrapFirstLine(s string, width int) string {
	lines := wrapLines(s, width)
	if len(lines) == 0 {
		return ""
	}
	return lines[0]
}

func wrapContinuation(s string, width int) []string {
	lines := wrapLines(s, width)
	if len(lines) <= 1 {
		return nil
	}
	return lines[1:]
}
