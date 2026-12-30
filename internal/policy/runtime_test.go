package policy

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestRuntimePolicyObservationOnlySimulation(t *testing.T) {
	// Active blocking mode MUST be rejected
	blockingYAML := []byte(`apiVersion: lasa.runtime-policy/v1
name: block-test
version: "1"
mode: enforce
rules:
  - id: RT-1
    title: block curl
    event_kind: exec
    commands: [curl]
`)
	if _, err := ParseRuntimePolicy(blockingYAML); err == nil {
		t.Fatal("expected non-observe_only runtime enforcement mode to be rejected")
	}

	obsYAML := []byte(`apiVersion: lasa.runtime-policy/v1
name: observe-test
version: "1"
mode: observe_only
rules:
  - id: RT-1
    title: Observe root shell execution
    severity: high
    event_kind: exec
    commands: [sh, bash]
    uid_equals: 0
    explanation: "Would flag root shell invocation in observe-only mode."
`)
	rp, err := ParseRuntimePolicy(obsYAML)
	if err != nil {
		t.Fatalf("ParseRuntimePolicy: %v", err)
	}
	events := []domain.RuntimeEvent{
		{ID: "e1", Kind: "exec", Command: "bash", UID: 0},
		{ID: "e2", Kind: "exec", Command: "nginx", UID: 33},
	}
	rep := SimulateRuntimePolicy(rp, events, 3)
	if rep.Mode != "observe_only" || rep.WouldDenyCount != 1 || !rep.CoverageGap || rep.LostEvents != 3 {
		t.Fatalf("unexpected runtime simulation report: %+v", rep)
	}

	// Blank and trimmed-duplicate runtime rule IDs must be rejected.
	blankID := []byte(`apiVersion: lasa.runtime-policy/v1
name: blank-id
version: "1"
mode: observe_only
rules:
  - id: "   "
    title: empty
    event_kind: exec
`)
	if _, err := ParseRuntimePolicy(blankID); err == nil {
		t.Fatal("expected blank runtime policy rule id to be rejected")
	}
	dupID := []byte(`apiVersion: lasa.runtime-policy/v1
name: dup-id
version: "1"
mode: observe_only
rules:
  - id: "RT-1"
    title: first
    event_kind: exec
  - id: " RT-1 "
    title: second
    event_kind: exec
`)
	if _, err := ParseRuntimePolicy(dupID); err == nil {
		t.Fatal("expected trimmed-duplicate runtime policy rule id to be rejected")
	}
}
