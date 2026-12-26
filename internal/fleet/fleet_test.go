package fleet

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestFleetEnrollRevokeDriftAndNoPlaintextToken(t *testing.T) {
	const synthTok = "synth-enrollment-token-9f8e7d6c5b4a"
	now := time.Now().UTC()
	p := filepath.Join(t.TempDir(), "fleet", "state.json")
	st, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", synthTok, "24h", 7*24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAssessment("host:srv-1", "PASS", now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAssessment("host:srv-1", "FAIL", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := Save(p, st); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(reloaded.Devices[0].AuthFingerprint, synthTok) {
		t.Fatal("plaintext token must never be persisted")
	}
	if len(reloaded.Drift) < 2 {
		t.Fatalf("expected enrolled + verdict_changed drift events, got %+v", reloaded.Drift)
	}
	if err := reloaded.Revoke("host:srv-1", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.RecordAssessment("host:srv-1", "PASS", now.Add(3*time.Hour)); err == nil {
		t.Fatal("revoked device must reject assessments")
	}
}
