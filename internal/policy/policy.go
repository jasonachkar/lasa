// Package policy implements LASA's declarative, strictly bounded, non-executing
// YAML policy evaluation engine (lasa.policy/v1).
//
// SECURITY INVARIANT: Evaluates only typed declarative predicates over a
// domain.Snapshot. Never executes scripts, shell commands, or arbitrary expressions.
package policy

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"gopkg.in/yaml.v3"
)

const MaxPolicyBytes = 512 << 10 // 512 KiB cap
const MaxPolicyRules = 256

// Document represents a declarative lasa.policy/v1 file.
type Document struct {
	APIVersion string `yaml:"apiVersion"`
	Name       string `yaml:"name"`
	Rules      []Rule `yaml:"rules"`
}

// Rule is one bounded declarative policy assertion.
type Rule struct {
	ID            string  `yaml:"id"`
	Title         string  `yaml:"title"`
	Severity      string  `yaml:"severity"`
	Type          string  `yaml:"type"` // control_must_pass, observation_equals, observation_max_int, no_findings_at_or_above, min_completeness_percent, require_fresh_vulndb
	Target        string  `yaml:"target,omitempty"`
	Expected      string  `yaml:"expected,omitempty"`
	MaxInt        int     `yaml:"max_int,omitempty"`
	MinPercent    float64 `yaml:"min_percent,omitempty"`
	Justification string  `yaml:"justification,omitempty"`
}

// RuleOutcome records one evaluated policy rule.
type RuleOutcome struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"` // PASS, FAIL, INCONCLUSIVE
	Detail   string `json:"detail"`
}

// EvaluationResult aggregates outcomes for a declarative Policy Document.
type EvaluationResult struct {
	PolicyName   string        `json:"policy_name"`
	Passed       bool          `json:"passed"`
	FailedCount  int           `json:"failed_count"`
	Inconclusive int           `json:"inconclusive_count"`
	Outcomes     []RuleOutcome `json:"outcomes"`
}

// LoadFile reads and validates a lasa.policy/v1 YAML document.
func LoadFile(path string) (*Document, error) {
	f, err := os.Open(path) // #nosec G304 -- explicitly supplied by operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("policy path %q is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse decodes and validates a lasa.policy/v1 YAML buffer.
func Parse(raw []byte) (*Document, error) {
	if len(raw) > MaxPolicyBytes {
		return nil, fmt.Errorf("policy file exceeds %d byte cap", MaxPolicyBytes)
	}
	var doc Document
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}
	if doc.APIVersion != "" && doc.APIVersion != "lasa.policy/v1" {
		return nil, fmt.Errorf("unsupported policy apiVersion %q (expected lasa.policy/v1)", doc.APIVersion)
	}
	if len(doc.Rules) == 0 {
		return nil, fmt.Errorf("policy must define at least one rule")
	}
	if len(doc.Rules) > MaxPolicyRules {
		return nil, fmt.Errorf("policy rule count %d exceeds limit %d", len(doc.Rules), MaxPolicyRules)
	}
	seen := map[string]bool{}
	for _, r := range doc.Rules {
		id := strings.TrimSpace(r.ID)
		if id == "" || strings.TrimSpace(r.Type) == "" {
			return nil, fmt.Errorf("policy rule requires non-empty id and type")
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate policy rule id %q", id)
		}
		seen[id] = true
	}
	return &doc, nil
}

// Evaluate checks all rules in doc against snap. Missing evidence produces
// INCONCLUSIVE (which prevents Passed=true), never a false PASS.
func Evaluate(doc *Document, snap *domain.Snapshot) EvaluationResult {
	if doc == nil {
		return EvaluationResult{Passed: false}
	}
	res := EvaluationResult{PolicyName: doc.Name, Passed: true}
	if snap == nil {
		res.Passed = false
		return res
	}

	ctrlByID := make(map[string]domain.ControlResult, len(snap.ControlResults))
	for _, c := range snap.ControlResults {
		ctrlByID[strings.ToUpper(c.ID)] = c
	}
	obsByKey := make(map[string]domain.Observation, len(snap.Observations))
	obsConflict := make(map[string]bool)
	for _, o := range snap.Observations {
		if obsConflict[o.Key] {
			continue
		}
		prev, ok := obsByKey[o.Key]
		if !ok {
			obsByKey[o.Key] = o
			continue
		}
		sameOrHost := prev.Subject == o.Subject ||
			((prev.Subject == "" || prev.Subject == snap.Host.ID) && (o.Subject == "" || o.Subject == snap.Host.ID))
		if sameOrHost && prev.State == domain.Observed && o.State == domain.Observed {
			if strings.TrimSpace(prev.Value) != strings.TrimSpace(o.Value) {
				obsConflict[o.Key] = true
				obsByKey[o.Key] = domain.Observation{
					ID:      prev.ID,
					Subject: prev.Subject,
					Key:     o.Key,
					State:   domain.Unknown,
					Source:  prev.Source,
				}
			}
			continue
		}
		if prev.State != domain.Observed && o.State == domain.Observed {
			obsByKey[o.Key] = o
		}
	}

	for _, r := range doc.Rules {
		out := evalRule(r, snap, ctrlByID, obsByKey)
		res.Outcomes = append(res.Outcomes, out)
		switch out.Status {
		case "FAIL":
			res.FailedCount++
			res.Passed = false
		case "INCONCLUSIVE":
			res.Inconclusive++
			res.Passed = false
		}
	}
	return res
}

func evalRule(r Rule, snap *domain.Snapshot, ctrls map[string]domain.ControlResult, obs map[string]domain.Observation) RuleOutcome {
	out := RuleOutcome{ID: r.ID, Title: r.Title, Severity: r.Severity}
	switch strings.ToLower(strings.TrimSpace(r.Type)) {
	case "control_must_pass":
		c, ok := ctrls[strings.ToUpper(strings.TrimSpace(r.Target))]
		if !ok {
			out.Status = "INCONCLUSIVE"
			out.Detail = "control " + r.Target + " was not present in snapshot"
			return out
		}
		switch c.Status {
		case domain.ControlPass:
			out.Status = "PASS"
			out.Detail = c.ID + " passed (" + c.Actual + ")"
		case domain.ControlFail:
			out.Status = "FAIL"
			out.Detail = c.ID + " failed: " + c.Reason
		default:
			out.Status = "INCONCLUSIVE"
			out.Detail = fmt.Sprintf("%s status=%s (%s)", c.ID, c.Status, c.Reason)
		}

	case "observation_equals":
		o, ok := obs[r.Target]
		if !ok || o.State != domain.Observed {
			out.Status = "INCONCLUSIVE"
			out.Detail = "observation " + r.Target + " not observed"
			return out
		}
		if strings.EqualFold(strings.TrimSpace(o.Value), strings.TrimSpace(r.Expected)) {
			out.Status = "PASS"
			out.Detail = fmt.Sprintf("%s = %s", r.Target, o.Value)
		} else {
			out.Status = "FAIL"
			out.Detail = fmt.Sprintf("%s = %s (expected %s)", r.Target, o.Value, r.Expected)
		}

	case "observation_max_int":
		o, ok := obs[r.Target]
		if !ok || o.State != domain.Observed {
			out.Status = "INCONCLUSIVE"
			out.Detail = "observation " + r.Target + " not observed"
			return out
		}
		n, err := strconv.Atoi(strings.TrimSpace(o.Value))
		if err != nil {
			out.Status = "INCONCLUSIVE"
			out.Detail = fmt.Sprintf("observation %s=%q is not an integer", r.Target, o.Value)
			return out
		}
		if n <= r.MaxInt {
			out.Status = "PASS"
			out.Detail = fmt.Sprintf("%s = %d (<= %d)", r.Target, n, r.MaxInt)
		} else {
			out.Status = "FAIL"
			out.Detail = fmt.Sprintf("%s = %d (exceeds max %d)", r.Target, n, r.MaxInt)
		}

	case "no_findings_at_or_above":
		thresh := sevRank(r.Expected)
		if thresh < 0 {
			out.Status = "INCONCLUSIVE"
			out.Detail = fmt.Sprintf("invalid severity threshold %q", r.Expected)
			return out
		}
		var hits []string
		var unknownSev []string
		for _, f := range snap.Findings {
			if f.Suppressed {
				continue
			}
			rank := sevRank(f.Severity)
			if rank < 0 {
				unknownSev = append(unknownSev, fmt.Sprintf("%s(%q)", f.RuleID, f.Severity))
				continue
			}
			if rank >= thresh {
				hits = append(hits, f.RuleID)
			}
		}
		if len(hits) > 0 {
			out.Status = "FAIL"
			out.Detail = fmt.Sprintf("%d unsuppressed finding(s) at or above %s", len(hits), r.Expected)
		} else if len(unknownSev) > 0 {
			out.Status = "INCONCLUSIVE"
			out.Detail = fmt.Sprintf("unsuppressed finding(s) with unrecognized severity: %s", strings.Join(unknownSev, ", "))
		} else {
			out.Status = "PASS"
			out.Detail = "zero unsuppressed findings at or above " + r.Expected
		}

	case "min_completeness_percent":
		if snap.Assessment == nil || snap.Assessment.AssuranceMetrics == nil {
			out.Status = "INCONCLUSIVE"
			out.Detail = "assurance metrics unavailable"
			return out
		}
		got := snap.Assessment.AssuranceMetrics.CompletenessPercent
		if got >= r.MinPercent {
			out.Status = "PASS"
			out.Detail = fmt.Sprintf("completeness %.1f%% >= %.1f%%", got, r.MinPercent)
		} else {
			out.Status = "FAIL"
			out.Detail = fmt.Sprintf("completeness %.1f%% < required %.1f%%", got, r.MinPercent)
		}

	case "require_fresh_vulndb":
		if snap.VulnDB == nil || !snap.VulnDB.Available || snap.VulnDB.Stale || snap.VulnDB.FutureTimestamp || snap.VulnDB.Partial || !snap.VulnDB.DistroCovered {
			out.Status = "FAIL"
			out.Detail = "offline vulnerability database is missing, stale, partial, or lacks distro coverage"
		} else {
			out.Status = "PASS"
			out.Detail = fmt.Sprintf("fresh offline advisory DB (%d advisories, %dh old)", snap.VulnDB.AdvisoryCount, snap.VulnDB.AgeHours)
		}

	default:
		out.Status = "INCONCLUSIVE"
		out.Detail = "unsupported policy rule type: " + r.Type
	}
	return out
}

func sevRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "informational", "info":
		return 0
	default:
		return -1
	}
}
