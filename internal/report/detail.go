package report

import (
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/explain"
)

// The sections of one explanation. Findings, controls, unknowns, network
// results and the explain command all render through these.

func (t uiTheme) inner(width int) int {
	if t.plain {
		return max(20, width)
	}
	return max(24, width-4)
}

// wrapped writes text under a hanging indent so nothing is clipped.
func (t uiTheme) wrapped(lines []string, prefix, text string, width int) []string {
	parts := wrapLines(text, max(12, width-len(prefix)))
	for i, part := range parts {
		lead := prefix
		if i > 0 {
			lead = strings.Repeat(" ", len(prefix))
		}
		lines = append(lines, lead+part)
	}
	return lines
}

// commands stay on one line so that a copy is exact.
func (t uiTheme) commands(lines []string, commands []string) []string {
	for _, c := range commands {
		lines = append(lines, "    "+t.styled(t.brandSub, true, Safe(c)))
	}
	return lines
}

func evidenceTags(ids []string) string {
	var out []string
	for _, id := range ids {
		if len(out) == 3 {
			out = append(out, "+"+strconv.Itoa(len(ids)-3))
			break
		}
		out = append(out, short(id))
	}
	if len(out) == 0 {
		return ""
	}
	return " [evidence " + strings.Join(out, ", ") + "]"
}

func pair(pairs []kvPair, label, value string) []kvPair {
	if strings.TrimSpace(value) == "" {
		return pairs
	}
	return append(pairs, kvPair{Label: label, Value: value})
}

func (t uiTheme) detailFound(d explain.Detail, extra []kvPair, width int) string {
	var pairs []kvPair
	pairs = pair(pairs, "Finding", d.Lead)
	result := d.Status
	if d.Severity != "" {
		result += " · " + d.Severity + " severity"
	}
	if d.Baseline != "" {
		result += " · baseline " + d.Baseline
	}
	pairs = pair(pairs, "Result", result)
	pairs = append(pairs, extra...)
	pairs = pair(pairs, "Expected", d.Expected)
	if !d.Observed.IsZero() {
		pairs = pair(pairs, "Scanned", d.Observed.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if r := d.Resources; len(r.Items) > 1 {
		pairs = pair(pairs, "Resources", strconv.Itoa(r.Pass)+" pass, "+strconv.Itoa(r.Fail)+" fail, "+strconv.Itoa(r.Unknown)+" unknown")
		for i, item := range r.Items {
			if i == 20 {
				pairs = pair(pairs, "More", strconv.Itoa(len(r.Items)-i+r.Omitted)+" not shown here; use the JSON report")
				break
			}
			value := item.Status
			if item.Actual != "" {
				value += " · " + item.Actual
			}
			pairs = pair(pairs, item.Name, value+evidenceTags(item.Evidence))
		}
	}
	return t.renderPanel("Detection & Affected Resource", "What LASA found", t.renderKVList(pairs, t.inner(width)), width, t.border)
}

func (t uiTheme) detailDecision(d explain.Detail, width int) string {
	var lines []string
	for i, step := range d.Steps {
		lines = t.wrapped(lines, strconv.Itoa(i+1)+". ", step.Text+evidenceTags(step.Evidence), t.inner(width))
	}
	for _, note := range d.Notes {
		lines = t.wrapped(lines, "Note: ", note, t.inner(width))
	}
	if len(lines) == 0 {
		return ""
	}
	return t.renderPanel("How LASA Decided", "Evidence in order", strings.Join(lines, "\n"), width, t.border)
}

func (t uiTheme) detailRisk(d explain.Detail, width int) string {
	r := d.Risk
	var pairs []kvPair
	pairs = pair(pairs, "Access", r.Access)
	pairs = pair(pairs, "Weakened", r.Weakened)
	pairs = pair(pairs, "At stake", r.Target)
	pairs = pair(pairs, "Impact", r.Consequence)
	for _, c := range r.Conditions {
		pairs = pair(pairs, "Condition", c)
	}
	for _, m := range r.Mitigations {
		pairs = pair(pairs, "Mitigation", m)
	}
	for _, g := range r.Unknowns {
		pairs = pair(pairs, "Unknown", g.Missing)
		pairs = pair(pairs, "  Effect", g.Effect)
		pairs = pair(pairs, "  Resolve", g.Resolve)
	}
	if len(pairs) == 0 {
		return ""
	}
	return t.renderPanel("Risk Context & Unknowns", "Why it matters and what is not proven", t.renderKVList(pairs, t.inner(width)), width, t.border)
}

var edgeMarks = map[explain.EdgeState][2]string{
	explain.EdgeObserved:    {"==>", "OBSERVED"},
	explain.EdgeDerived:     {"-->", "DERIVED"},
	explain.EdgeConditional: {"..>", "CONDITIONAL"},
	explain.EdgeBlocked:     {"-X-", "BLOCKED"},
	explain.EdgeUnknown:     {"-?-", "UNKNOWN"},
}

// graphLines draws a vertical path. The state is written in words and in the
// arrow shape, so it survives without color. selected is -1 for no selection.
func (t uiTheme) graphLines(g explain.Graph, selected, width int) []string {
	labels := map[string]string{}
	for _, n := range g.Nodes {
		labels[n.ID] = n.Label
	}
	var lines []string
	previous := ""
	for i, e := range g.Edges {
		mark := edgeMarks[e.State]
		number := strconv.Itoa(i+1) + "."
		if i == selected {
			number = "> " + number
		}
		if e.From != previous {
			lines = t.wrapped(lines, number+" ", labels[e.From], width)
		} else {
			lines = append(lines, number+" (from the step above)")
		}
		lines = t.wrapped(lines, "     "+mark[0]+" ", mark[1]+": "+e.Verb, width)
		lines = t.wrapped(lines, "     ", labels[e.To], width)
		previous = e.To
		if i == selected || selected < 0 {
			lines = t.wrapped(lines, "       why: ", e.Reason+" Basis: "+e.Basis+"."+evidenceTags(e.Evidence), width)
		}
	}
	if g.NoPath != "" {
		lines = t.wrapped(lines, "Path ends: ", g.NoPath, width)
	}
	if g.Truncated {
		lines = t.wrapped(lines, "Truncated: ", "more branches exist than are drawn here.", width)
	}
	if len(g.Edges) > 0 {
		lines = t.wrapped(lines, "Legend: ", "==> observed  --> derived  ..> conditional  -X- blocked  -?- unknown", width)
	}
	return lines
}

func (t uiTheme) detailGraph(d explain.Detail, selected, width int) string {
	lines := t.graphLines(d.Graph, selected, t.inner(width))
	if len(lines) == 0 {
		return ""
	}
	return t.renderPanel("Conditional Attack Path", "Only what the evidence supports", strings.Join(lines, "\n"), width, t.border)
}

func (t uiTheme) detailFix(d explain.Detail, extraCommand string, width int) string {
	inner := t.inner(width)
	f := d.Fix
	var lines []string
	heading := func(s string) { lines = append(lines, t.styled(t.brand, true, s)) }
	list := func(title string, values []string) {
		if len(values) == 0 {
			return
		}
		heading(title)
		for _, v := range values {
			if strings.HasPrefix(v, "sudo ") || strings.HasPrefix(v, "lasa ") || v == "pmset -g custom" {
				lines = t.commands(lines, []string{v})
				continue
			}
			lines = t.wrapped(lines, "  - ", v, inner)
		}
	}
	field := func(label, value string) {
		if value != "" {
			lines = t.wrapped(lines, label+": ", value, inner)
		}
	}
	if len(f.Check) > 0 {
		heading("1. Check (read-only)")
		lines = t.commands(lines, f.Check)
	}
	list("1. Check (read-only review)", f.Manual)
	field("What it shows", f.Confirm)
	field("Owner", f.Owner)
	field("Privilege", f.Privilege)
	field("Target", f.Target)
	list("2. Change (review first; LASA never runs it)", f.Change)
	if extraCommand != "" {
		heading("Suggested command (review before running)")
		lines = t.commands(lines, []string{extraCommand})
	}
	field("Effects", f.Effects)
	field("Before changing", f.Backup)
	field("Apply", f.Reload)
	field("Roll back", f.Rollback)
	list("3. Verify", f.Verify)
	list("4. Recheck with LASA", d.Recheck)
	list("References", d.References)
	if len(lines) == 0 {
		return ""
	}
	return t.renderPanel("Investigation, Remediation & Verification", "For this result on this host", strings.Join(lines, "\n"), width, t.border)
}

// RenderDetail renders one explanation for a control or network result.
func RenderDetail(d explain.Detail, options TerminalOptions) []byte {
	t := newTheme(options)
	heading := []string{Safe(d.RuleID) + " · " + Safe(d.Status)}
	heading = t.wrapped(heading, "", d.Title, t.inner(t.width))
	blocks := []string{
		t.renderPanel("Explanation", "", strings.Join(heading, "\n"), t.width, t.border),
		t.detailFound(d, nil, t.width),
		t.detailDecision(d, t.width),
		t.detailRisk(d, t.width),
		t.detailGraph(d, -1, t.width),
		t.detailFix(d, "", t.width),
	}
	return []byte(strings.Join(nonEmpty(blocks), "\n\n") + "\n")
}

// RenderGraph renders the path of one explanation with one edge expanded.
func RenderGraph(d explain.Detail, selected int, options TerminalOptions) []byte {
	t := newTheme(options)
	return []byte(t.detailGraph(d, selected, t.width) + "\n")
}
