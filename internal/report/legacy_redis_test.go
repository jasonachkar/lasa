package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Match the v0.11.0 result shape. The raw value was independently copied into
// actual, reason and the digest used to identify the observation.
func TestLegacyRedisProjectionRemovesAllCopiesAndRebindsReferences(t *testing.T) {
	const id = "LASA-LNX-CFG-0498"
	const canary = "FixtureCanary21403 another word"
	const key = "lnx4.cfg.redis_conf.requirepass"
	o := domain.Fact("host", key, canary, "/etc/redis/redis.conf", "hardening-v4", domain.Observed, time.Unix(12, 0).UTC())
	refs := []string{o.ID}
	edge := domain.Edge{From: "host", To: "host", Evidence: refs}
	s := domain.Snapshot{
		Schema: domain.SchemaVersion, Host: domain.Host{ID: "host", OS: "linux"}, ScanID: "fixture", ScannerVersion: "0.11.0",
		EvidenceManifest: &domain.EvidenceManifest{Schema: "legacy"},
		Observations:     []domain.Observation{o, {ID: "dep", Key: "derived", State: domain.Unknown, Evidence: refs}},
		Graph:            domain.Graph{Nodes: []domain.Node{{ID: "host", Kind: "host"}}, Edges: []domain.Edge{edge}},
		Findings:         []domain.Finding{{ID: "f", RuleID: id, Subject: "host", Severity: "high", Confidence: "high", Exposure: domain.Local, Evidence: refs, Path: domain.AttackPath{Edges: []domain.Edge{edge}, Evidence: refs}, Description: "observed: " + canary}},
		Evaluations:      []domain.Evaluation{{RuleID: id, Evidence: refs, Reason: "observed " + key + "=" + canary + " (not )"}},
		ControlResults:   []domain.ControlResult{{ID: id, Version: "1", Status: domain.ControlPass, Title: "Redis requires client authentication", Actual: canary, Reason: "observed " + key + "=" + canary + " (not )", Evidence: refs, ResourceOutcomes: []domain.ResourceOutcome{{Actual: canary, Reason: canary, Evidence: refs}}}},
	}
	raw, _ := json.Marshal(s)
	d, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if d.EvidenceManifest != nil {
		t.Error("redaction retained a manifest over different content")
	}
	for _, format := range []string{"json", "html", "sarif", "secureobs", "terminal"} {
		out, err := Render(d, format)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"FixtureCanary21403", "another word", o.ID} {
			if bytes.Contains(out, []byte(value)) {
				t.Errorf("%s still contains secret material or its old observation digest", format)
			}
		}
		if format == "json" {
			again, err := Decode(out)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(again.ControlResults[0].Evidence, again.Evaluations[0].Evidence) {
				t.Error("observation references diverged")
			}
			if b, _ := Marshal(again); !bytes.Equal(out, b) {
				t.Error("redaction must be idempotent")
			}
		}
	}
	_ = domain.SanitizeSnapshot(s)
	if after, _ := json.Marshal(s); !bytes.Equal(after, raw) {
		t.Error("redaction changed caller-owned data")
	}
}

func TestLegacyGitHelperIsRemovedFromLinkedResults(t *testing.T) {
	const v = "!operator FixtureHelperCredential99192"
	o := domain.Fact("m", domain.GitHelperKey, v, "~/.gitconfig", "darwin", domain.Observed, time.Unix(23, 0).UTC())
	c := domain.ControlResult{ID: "LASA-MACOS-WKL-009", Status: domain.ControlPass, Actual: v, Reason: "observed " + v, Evidence: []string{o.ID}}
	for _, obs := range [][]domain.Observation{{o}, nil} {
		b, err := Marshal(domain.Snapshot{ScanID: "fixture", Observations: obs, ControlResults: []domain.ControlResult{c}})
		if err != nil || bytes.Contains(b, []byte("FixtureHelperCredential99192")) || bytes.Contains(b, []byte(o.ID)) {
			t.Fatalf("sensitive helper survived a historical report migration, observations=%d value=%t digest=%t", len(obs), bytes.Contains(b, []byte("FixtureHelperCredential99192")), bytes.Contains(b, []byte(o.ID)))
		}
	}
}
