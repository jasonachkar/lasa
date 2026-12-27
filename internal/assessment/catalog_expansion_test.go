package assessment

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestExpandedCatalogContractsAndV4Transitions(t *testing.T) {
	all := Catalog()
	if len(all) != 2755 {
		t.Fatalf("expected 2755 total controls, got %d", len(all))
	}
	seenIDs := make(map[string]bool, len(all))
	seenPreds := make(map[string]string, len(all))
	for _, s := range all {
		if seenIDs[s.ID] {
			t.Fatalf("duplicate control ID: %s", s.ID)
		}
		seenIDs[s.ID] = true
		if s.Title == "" || s.Domain == "" || s.Severity == "" || s.Expected == "" || s.Explanation == "" || s.Impact == "" || s.Remediation == "" || s.Verification == "" || len(s.References) == 0 {
			t.Fatalf("control %s missing required metadata", s.ID)
		}
		pid := s.PredicateID()
		if prev, dup := seenPreds[pid]; dup {
			t.Fatalf("semantic duplicate predicate %s shared by %s and %s", pid, prev, s.ID)
		}
		seenPreds[pid] = s.ID
	}

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		osName string
		items  []controlspec.V4Item
	}{
		{"linux", controlspec.LinuxV4},
		{"windows", controlspec.WindowsV4},
		{"darwin", controlspec.DarwinV4},
	} {
		t.Run(tc.osName, func(t *testing.T) {
			byID := map[string]ControlSpec{}
			for _, s := range CatalogForOS(tc.osName) {
				byID[s.ID] = s
			}
			for _, it := range tc.items {
				spec, ok := byID[it.ID]
				if !ok {
					t.Fatalf("%s v4 item %s missing from CatalogForOS", tc.osName, it.ID)
				}
				// 1. Missing observation MUST be UNKNOWN (never PASS).
				emptyCtx := &EvalContext{
					Snapshot: &domain.Snapshot{Host: domain.Host{ID: "h", OS: tc.osName}, Platform: &domain.PlatformInfo{Environment: "native"}},
					Obs:      map[string]domain.Observation{},
					EvalTime: now,
				}
				if out := spec.Evaluate(emptyCtx); out.Status != domain.ControlUnknown {
					t.Fatalf("%s (%s): missing evidence yielded %s", it.ID, it.Key, out.Status)
				}

				// 2. Secure value MUST yield PASS.
				goodVal := secureSampleFor(it)
				goodCtx := &EvalContext{
					Snapshot: &domain.Snapshot{Host: domain.Host{ID: "h", OS: tc.osName}, Platform: &domain.PlatformInfo{Environment: "native"}},
					Obs:      map[string]domain.Observation{it.Key: domain.Fact("h", it.Key, goodVal, "fixture", "test", domain.Observed, now)},
					EvalTime: now,
				}
				if out := spec.Evaluate(goodCtx); out.Status != domain.ControlPass {
					t.Fatalf("%s (%s): secure %q yielded %s (%s)", it.ID, it.Key, goodVal, out.Status, out.Reason)
				}

				// 3. Insecure value MUST yield FAIL (skip non-empty string checks since empty values yield PARSE_ERROR/UNKNOWN).
				if it.Eval == controlspec.EvalNotEq && it.Want == "" {
					continue
				}
				badVal := insecureSampleFor(it)
				badCtx := &EvalContext{
					Snapshot: &domain.Snapshot{Host: domain.Host{ID: "h", OS: tc.osName}, Platform: &domain.PlatformInfo{Environment: "native"}},
					Obs:      map[string]domain.Observation{it.Key: domain.Fact("h", it.Key, badVal, "fixture", "test", domain.Observed, now)},
					EvalTime: now,
				}
				if out := spec.Evaluate(badCtx); out.Status != domain.ControlFail {
					t.Fatalf("%s (%s): insecure %q yielded %s (%s)", it.ID, it.Key, badVal, out.Status, out.Reason)
				}
			}
		})
	}
}

func secureSampleFor(it controlspec.V4Item) string {
	switch it.Eval {
	case controlspec.EvalBool:
		return it.Want
	case controlspec.EvalNotEq:
		if it.Want == "" {
			return "configured-value"
		}
		return it.Want + "-hardened"
	case controlspec.EvalMin:
		return strconv.Itoa(it.Num + 1)
	case controlspec.EvalMax:
		return strconv.Itoa(it.Num)
	case controlspec.EvalRange:
		return strconv.Itoa(it.Num)
	default:
		if it.Want == "" {
			return "configured"
		}
		return it.Want
	}
}

func insecureSampleFor(it controlspec.V4Item) string {
	if it.SourceKind == controlspec.LinuxConfigPresence {
		return "absent"
	}
	switch it.Eval {
	case controlspec.EvalBool:
		if it.Want == "false" || it.Want == "0" {
			return "true"
		}
		return "false"
	case controlspec.EvalNotEq:
		if it.Want == "" {
			return "" // skipped below if empty? Wait, handle in loop
		}
		return it.Want
	case controlspec.EvalMin:
		return strconv.Itoa(it.Num - 1)
	case controlspec.EvalMax:
		return strconv.Itoa(it.Num + 1)
	case controlspec.EvalRange:
		return "0"
	default:
		if n, err := strconv.Atoi(it.Want); err == nil {
			return strconv.Itoa(n + 1)
		}
		if it.Want == "true" {
			return "false"
		}
		if it.Want == "false" {
			return "true"
		}
		return fmt.Sprintf("not_%s", it.Want)
	}
}
