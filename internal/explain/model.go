// Package explain derives one deterministic, evidence-backed view of a control
// result, finding, device result or cross-asset result from a saved report.
//
// It never decides a verdict: the recorded result stands, and the control's own
// evaluator is re-run only to recover what it read and compared. It performs no
// I/O, subprocess or network call. Strings taken from a report are data; every
// command it offers is built from constants in the control registry.
package explain

import "time"

// Kind says how much a fact can be relied on.
type Kind string

const (
	Observed      Kind = "observed"
	Default       Kind = "documented default"
	Derived       Kind = "derived"
	Unavailable   Kind = "unavailable"
	Contradictory Kind = "contradictory"
)

// EdgeState says how one step of a risk graph is supported.
type EdgeState string

const (
	EdgeObserved    EdgeState = "observed"
	EdgeDerived     EdgeState = "derived"
	EdgeConditional EdgeState = "conditional"
	EdgeBlocked     EdgeState = "blocked"
	EdgeUnknown     EdgeState = "unknown"
)

// Fact is one recorded observation used by a decision.
type Fact struct {
	EvidenceID string    `json:"evidence_id,omitempty"`
	Key        string    `json:"key,omitempty"`
	Label      string    `json:"label,omitempty"`
	Value      string    `json:"value,omitempty"`
	Kind       Kind      `json:"kind,omitempty"`
	Layer      string    `json:"layer,omitempty"` // configured, running or inventory
	Source     string    `json:"source,omitempty"`
	Collector  string    `json:"collector,omitempty"`
	Scope      string    `json:"scope,omitempty"`
	At         time.Time `json:"at,omitempty"`
	Note       string    `json:"note,omitempty"`
}

// Step is one ordered part of how the result was reached.
type Step struct {
	Text     string   `json:"text,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Resource is one affected, passing or unresolved resource.
type Resource struct {
	ID       string   `json:"id,omitempty"`
	Type     string   `json:"type,omitempty"`
	Name     string   `json:"name,omitempty"`
	Status   string   `json:"status,omitempty"`
	Actual   string   `json:"actual,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Resources counts outcomes. Omitted resources are never implied to pass.
type Resources struct {
	Items            []Resource `json:"items,omitempty"`
	Pass             int        `json:"pass,omitempty"`
	Fail             int        `json:"fail,omitempty"`
	Unknown          int        `json:"unknown,omitempty"`
	Other            int        `json:"other,omitempty"`
	Omitted          int        `json:"omitted,omitempty"`
	Truncated        bool       `json:"truncated,omitempty"`
	TruncationReason string     `json:"truncation_reason,omitempty"`
}

// Gap is a missing fact, what it affects and the smallest safe way to get it.
type Gap struct {
	Missing string `json:"missing,omitempty"`
	Effect  string `json:"effect,omitempty"`
	Resolve string `json:"resolve,omitempty"`
}

// Risk describes what could follow, and under which conditions.
type Risk struct {
	Access      string   `json:"access,omitempty"`
	Weakened    string   `json:"weakened,omitempty"`
	Target      string   `json:"target,omitempty"`
	Consequence string   `json:"consequence,omitempty"`
	Conditions  []string `json:"conditions,omitempty"`
	Mitigations []string `json:"mitigations,omitempty"`
	Unknowns    []Gap    `json:"unknowns,omitempty"`
}

// Node is an entity, condition or boundary in a risk graph.
type Node struct {
	ID    string `json:"id,omitempty"`
	Label string `json:"label,omitempty"`
}

// Edge is one reasoned step between two nodes.
type Edge struct {
	From     string    `json:"from,omitempty"`
	To       string    `json:"to,omitempty"`
	Verb     string    `json:"verb,omitempty"`
	State    EdgeState `json:"state,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Evidence []string  `json:"evidence,omitempty"`
	Basis    string    `json:"basis,omitempty"`
}

// Graph is bounded. NoPath explains why no access path can be established.
type Graph struct {
	Nodes     []Node `json:"nodes,omitempty"`
	Edges     []Edge `json:"edges,omitempty"`
	NoPath    string `json:"no_path,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Label returns the text of a node, for renderers that list edges.
func (g Graph) Label(id string) string {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n.Label
		}
	}
	return id
}

// Fix is read-only investigation first, then a change to the governing source.
type Fix struct {
	Check []string `json:"check,omitempty"` // read-only commands, built from registry constants
	// Manual holds read-only review instructions that are not commands.
	Manual    []string `json:"manual,omitempty"`
	Confirm   string   `json:"confirm,omitempty"`
	Owner     string   `json:"owner,omitempty"`
	Privilege string   `json:"privilege,omitempty"`
	Target    string   `json:"target,omitempty"`
	Change    []string `json:"change,omitempty"`
	Effects   string   `json:"effects,omitempty"`
	Backup    string   `json:"backup,omitempty"`
	Reload    string   `json:"reload,omitempty"`
	Rollback  string   `json:"rollback,omitempty"`
	Verify    []string `json:"verify,omitempty"`
}

// Detail is the complete explanation of one result.
type Detail struct {
	Subject     string    `json:"subject,omitempty"` // control ID, finding ID, or asset and control
	RuleID      string    `json:"rule_id,omitempty"`
	RuleVersion string    `json:"rule_version,omitempty"`
	Title       string    `json:"title,omitempty"`
	Status      string    `json:"status,omitempty"`
	Severity    string    `json:"severity,omitempty"`
	Baseline    string    `json:"baseline,omitempty"`
	Mandatory   bool      `json:"mandatory,omitempty"`
	Lead        string    `json:"lead,omitempty"`
	Expected    string    `json:"expected,omitempty"`
	Observed    time.Time `json:"observed,omitempty"`
	Facts       []Fact    `json:"facts,omitempty"`
	Steps       []Step    `json:"steps,omitempty"`
	Resources   Resources `json:"resources,omitempty"`
	Risk        Risk      `json:"risk,omitempty"`
	Graph       Graph     `json:"graph,omitempty"`
	Fix         Fix       `json:"fix,omitempty"`
	Recheck     []string  `json:"recheck,omitempty"`
	References  []string  `json:"references,omitempty"`
	Notes       []string  `json:"notes,omitempty"`

	// Strategy names which reviewed source and mechanism produced this view.
	Strategy Strategy `json:"strategy,omitempty"`
}

// Strategy records how a detail was assembled, for the coverage inventory.
type Strategy struct {
	Evaluation  string `json:"evaluation,omitempty"`
	Source      string `json:"source,omitempty"`
	Mechanism   string `json:"mechanism,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Graph       string `json:"graph,omitempty"`
}
