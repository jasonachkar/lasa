package domain

import (
	"strings"
	"testing"
	"time"
)

func TestSanitizeSnapshotRemovesLegacyRedisSecretsBeforeExport(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "redislegacy1"
	s := Snapshot{
		Schema: SchemaVersion,
		Host:   Host{ID: "h-redis", OS: "linux"},
		Observations: []Observation{{
			ID: "o1", Key: "lnx4.cfg.redis_conf.requirepass", Value: secret,
			State: Observed, Source: "/etc/redis/redis.conf", Collector: "hardening-v4", At: time.Now().UTC(),
		}, {
			ID: "o2", Key: "generic.info", Value: "requirepass " + secret,
			State: Observed, Source: "/etc/redis/redis.conf", Collector: "hardening-v4", At: time.Now().UTC(),
		}},
		HistoricalObservations: []Observation{{
			ID: "h1", Key: "lnx4.cfg.redis_conf.requirepass", Value: secret, State: Observed,
		}},
		Findings: []Finding{{
			ID: "f1", Title: "Redis auth", Description: "requirepass " + secret, Remediation: "rotate",
		}},
	}
	clean := SanitizeSnapshot(s)
	blob := clean.Observations[0].Value + clean.Observations[1].Value + clean.HistoricalObservations[0].Value + clean.Findings[0].Description
	if strings.Contains(blob, secret) {
		t.Fatalf("sanitized snapshot retained Redis secret: %s", blob)
	}
	if s.Observations[0].Value != secret {
		t.Fatal("SanitizeSnapshot mutated the caller snapshot")
	}
	if clean.Observations[0].Value != PresenceConfigured {
		t.Fatalf("legacy requirepass value should become presence %q, got %q", PresenceConfigured, clean.Observations[0].Value)
	}
}

func TestPresenceStateTreatsEmptyCredentialAsAbsent(t *testing.T) {
	if PresenceState(false) != PresenceAbsent {
		t.Fatal("empty or disabled credential must be absent")
	}
	if PresenceState(true) != PresenceConfigured {
		t.Fatal("non-empty credential material must be recorded as configured")
	}
}
