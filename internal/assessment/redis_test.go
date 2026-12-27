package assessment

import (
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestRedisPresenceCannotBeInferredFromArbitraryEvidence(t *testing.T) {
	now := time.Now().UTC()
	const id = "LASA-LNX-CFG-0498"
	const canary = "FixtureRedisUnknown82839"
	for val, expected := range map[string]domain.ControlStatus{"configured": domain.ControlPass, "absent": domain.ControlFail, "true": domain.ControlUnknown, "not_configured": domain.ControlUnknown, canary: domain.ControlUnknown} {
		s := domain.Snapshot{Host: domain.Host{OS: "linux", ID: "h"}, Completed: now, Observations: []domain.Observation{
			domain.Fact("h", "workload.redis.present", "1", "file", "workloads", domain.Observed, now),
			domain.Fact("h", "lnx4.cfg.redis_conf.requirepass", val, "file", "hardening-v4", domain.Observed, now),
		}}
		r := resultFor(t, &s, id, Options{})
		if r.Status != expected || strings.Contains(r.Reason+r.Actual, canary) {
			t.Errorf("expected %s, got %s or unsafe output", expected, r.Status)
		}
		if r.Version != "2" {
			t.Error("mixed legacy and normalized semantics")
		}
	}
}

func TestRedisVerificationDoesNotPrintCredentials(t *testing.T) {
	for _, spec := range CatalogForOS("linux") {
		if strings.Contains(spec.Verification, "grep") && strings.Contains(spec.Verification, "requirepass") {
			t.Errorf("%s suggests printing the credential", spec.ID)
		}
	}
}
