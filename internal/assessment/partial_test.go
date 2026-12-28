package assessment

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestPartialObservationCannotPassButStillFails(t *testing.T) {
	evaluate := func(value, completeness string) domain.ControlStatus {
		snap := &domain.Snapshot{Host: domain.Host{ID: "h", OS: "linux"}}
		for _, key := range []string{"priv.polkit_rules_count", "priv.polkit_writable_rules", "priv.polkit_unconditional_allow"} {
			v := value
			if key == "priv.polkit_rules_count" {
				v = "2"
			}
			snap.Observations = append(snap.Observations, domain.Observation{ID: key, Key: key, Value: v, State: domain.Observed, Completeness: completeness})
		}
		results, _, _ := Evaluate(snap, Options{Selected: map[string]bool{"LASA-SUDO-010": true}})
		return results[0].Status
	}
	if got := evaluate("0", ""); got != domain.ControlPass {
		t.Fatalf("complete clean input: %s", got)
	}
	if got := evaluate("0", domain.CompletenessPartial); got != domain.ControlUnknown {
		t.Fatalf("partial clean input: %s", got)
	}
	if got := evaluate("1", domain.CompletenessPartial); got != domain.ControlFail {
		t.Fatalf("partial input with a violation: %s", got)
	}
}
