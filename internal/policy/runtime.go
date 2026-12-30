package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"gopkg.in/yaml.v3"
)

// RuntimePolicy defines a strictly observation-only runtime policy
// (lasa.runtime-policy/v1) evaluated against historical or observed
// domain.RuntimeEvent streams.
//
// SECURITY INVARIANT: Observation-only. NEVER blocks syscalls, terminates
// processes, or activates kernel enforcement programs.
type RuntimePolicy struct {
	APIVersion string              `yaml:"apiVersion" json:"api_version"`
	Name       string              `yaml:"name" json:"name"`
	Version    string              `yaml:"version" json:"version"`
	Mode       string              `yaml:"mode" json:"mode"` // MUST be "observe_only"
	Scope      string              `yaml:"scope,omitempty" json:"scope,omitempty"`
	Rules      []RuntimePolicyRule `yaml:"rules" json:"rules"`
}

// RuntimePolicyRule specifies one typed observation-only runtime condition.
type RuntimePolicyRule struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Severity    string   `yaml:"severity" json:"severity"`
	EventKind   string   `yaml:"event_kind" json:"event_kind"` // exec, connect, bind, setuid, unshare, module_load, etc.
	Commands    []string `yaml:"commands,omitempty" json:"commands,omitempty"`
	Ports       []uint16 `yaml:"ports,omitempty" json:"ports,omitempty"`
	UIDEquals   *uint32  `yaml:"uid_equals,omitempty" json:"uid_equals,omitempty"`
	Explanation string   `yaml:"explanation" json:"explanation"`
}

// WouldDenyEvent records one explainable observation-only policy hit.
type WouldDenyEvent struct {
	RuleID      string              `json:"rule_id"`
	RuleTitle   string              `json:"rule_title"`
	Severity    string              `json:"severity"`
	Event       domain.RuntimeEvent `json:"event"`
	Explanation string              `json:"explanation"`
}

// RuntimePolicyReport summarizes observation-only runtime simulation results,
// explicitly tracking event loss and coverage gaps.
type RuntimePolicyReport struct {
	PolicyName      string           `json:"policy_name"`
	PolicyVersion   string           `json:"policy_version"`
	Mode            string           `json:"mode"`
	EvaluatedAt     time.Time        `json:"evaluated_at"`
	TotalEvents     int              `json:"total_events"`
	LostEvents      uint64           `json:"lost_events"`
	CoverageGap     bool             `json:"coverage_gap"`
	WouldDenyCount  int              `json:"would_deny_count"`
	WouldDenyEvents []WouldDenyEvent `json:"would_deny_events,omitempty"`
	Limitations     []string         `json:"limitations"`
}

// ParseRuntimePolicy decodes and strictly validates an observation-only runtime policy.
func ParseRuntimePolicy(raw []byte) (*RuntimePolicy, error) {
	if len(raw) > MaxPolicyBytes {
		return nil, fmt.Errorf("runtime policy exceeds %d byte cap", MaxPolicyBytes)
	}
	var rp RuntimePolicy
	if err := yaml.Unmarshal(raw, &rp); err != nil {
		return nil, fmt.Errorf("parse runtime policy: %w", err)
	}
	if rp.APIVersion != "lasa.runtime-policy/v1" {
		return nil, fmt.Errorf("unsupported runtime policy apiVersion %q", rp.APIVersion)
	}
	if rp.Mode == "" {
		rp.Mode = "observe_only"
	}
	if rp.Mode != "observe_only" {
		return nil, fmt.Errorf("active runtime enforcement mode %q is unsupported; only observe_only is permitted", rp.Mode)
	}
	if len(rp.Rules) == 0 || len(rp.Rules) > MaxPolicyRules {
		return nil, fmt.Errorf("runtime policy rule count %d out of bounds (1..%d)", len(rp.Rules), MaxPolicyRules)
	}
	seen := map[string]bool{}
	for _, r := range rp.Rules {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return nil, fmt.Errorf("runtime policy rule requires non-empty id")
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate runtime policy rule id %q", id)
		}
		seen[id] = true
	}
	return &rp, nil
}

// SimulateRuntimePolicy evaluates rp against observed runtime events and lost-event counts.
func SimulateRuntimePolicy(rp *RuntimePolicy, events []domain.RuntimeEvent, lost uint64) RuntimePolicyReport {
	rep := RuntimePolicyReport{
		PolicyName:    rp.Name,
		PolicyVersion: rp.Version,
		Mode:          "observe_only",
		EvaluatedAt:   time.Now().UTC(),
		TotalEvents:   len(events),
		LostEvents:    lost,
		CoverageGap:   lost > 0,
		Limitations: []string{
			"Observation-only simulation: LASA does not block syscalls or act as an active EDR/prevention agent.",
		},
	}
	if lost > 0 {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("%d kernel runtime event(s) were lost; coverage is incomplete", lost))
	}
	for _, ev := range events {
		for _, r := range rp.Rules {
			if matchRuntimeRule(r, ev) {
				rep.WouldDenyEvents = append(rep.WouldDenyEvents, WouldDenyEvent{
					RuleID:      r.ID,
					RuleTitle:   r.Title,
					Severity:    r.Severity,
					Event:       ev,
					Explanation: r.Explanation,
				})
			}
		}
	}
	rep.WouldDenyCount = len(rep.WouldDenyEvents)
	return rep
}

func matchRuntimeRule(r RuntimePolicyRule, ev domain.RuntimeEvent) bool {
	if r.EventKind != "" && !strings.EqualFold(r.EventKind, ev.Kind) {
		return false
	}
	if r.UIDEquals != nil && ev.UID != *r.UIDEquals {
		return false
	}
	if len(r.Commands) > 0 {
		matched := false
		for _, cmd := range r.Commands {
			if strings.EqualFold(cmd, ev.Command) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(r.Ports) > 0 {
		matched := false
		for _, p := range r.Ports {
			if p == ev.Port {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
