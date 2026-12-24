package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestLinuxV3CatalogPassFailAndUnknown(t *testing.T) {
	specs := linuxV3Catalog()
	if len(specs) != 128 {
		t.Fatalf("expected 128 linuxV3Catalog controls, got %d", len(specs))
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	emptyCtx := &EvalContext{
		Snapshot: &domain.Snapshot{
			Schema:    domain.SchemaVersion,
			Completed: now,
			Host:      domain.Host{ID: "lin-empty", OS: "linux"},
			Platform:  &domain.PlatformInfo{Environment: "native"},
		},
		Obs: map[string]domain.Observation{},
	}

	// 1. Empty snapshot -> ZERO PASS across all 128 controls.
	for _, s := range specs {
		out := s.Evaluate(emptyCtx)
		if out.Status == domain.ControlPass {
			t.Fatalf("linuxV3 control %s produced FALSE PASS on empty snapshot", s.ID)
		}
	}

	// 2. Verify buildLinuxCompact covers every kind (eq, bool1, min, max, zero) in PASS and FAIL.
	passVals := map[string]string{
		"vm.unprivileged_userfaultfd":    "0",
		"kernel.io_uring_disabled":       "2",
		"net.ipv4.tcp_synack_retries":    "2",
		"ssh.hardening.loglevel_verbose": "1",
		"pkg.localpkg_gpgcheck":          "1",
	}
	failVals := map[string]string{
		"vm.unprivileged_userfaultfd":    "1",
		"kernel.io_uring_disabled":       "0",
		"net.ipv4.tcp_synack_retries":    "5",
		"ssh.hardening.loglevel_verbose": "0",
		"pkg.localpkg_gpgcheck":          "0",
	}
	mkCtx := func(vals map[string]string) *EvalContext {
		obs := make(map[string]domain.Observation, len(vals))
		for k, v := range vals {
			obs[k] = domain.Observation{ID: "obs-" + k, Key: k, Value: v, State: domain.Observed}
		}
		return &EvalContext{Snapshot: emptyCtx.Snapshot, Obs: obs}
	}
	byID := map[string]ControlSpec{}
	for _, s := range specs {
		byID[s.ID] = s
	}
	for _, id := range []string{"LASA-KRN-034", "LASA-KRN-035", "LASA-NET-031", "LASA-SSH-022", "LASA-PKG-007"} {
		if got := byID[id].Evaluate(mkCtx(passVals)).Status; got != domain.ControlPass {
			t.Errorf("%s expected PASS, got %s", id, got)
		}
		if got := byID[id].Evaluate(mkCtx(failVals)).Status; got != domain.ControlFail {
			t.Errorf("%s expected FAIL, got %s", id, got)
		}
	}
}
