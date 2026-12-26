package fleet

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestFleetRejectsReplayExpiredRevokedAndKeepsVerdictWhenUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "host.json")
	raw := []byte(`{"schema":"lasa.report/v1","scan_id":"scan-1","completed":"2026-12-25T11:00:00Z","host":{"id":"host:srv-1"},"assessment":{"verdict":"FAIL"}}`)
	if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	token, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", token, "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.SubmitReport("host:srv-1", token, "nonce-1", reportPath, now); err != nil {
		t.Fatal(err)
	}
	if st.Devices[0].LastVerdict != "FAIL" {
		t.Fatalf("expected FAIL verdict, got %s", st.Devices[0].LastVerdict)
	}
	if err := st.SubmitReport("host:srv-1", token, "nonce-1", reportPath, now.Add(time.Minute)); err == nil {
		t.Fatal("replayed nonce accepted")
	}
	if err := st.SubmitReport("host:srv-1", "wrong", "nonce-2", reportPath, now.Add(time.Minute)); err == nil {
		t.Fatal("wrong credential accepted")
	}
	if err := st.MarkUnavailable("host:srv-1", "temporary connectivity loss", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if st.Devices[0].LastVerdict != "FAIL" {
		t.Fatal("unavailable device findings were resolved")
	}
	if err := st.Revoke("host:srv-1", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.SubmitReport("host:srv-1", token, "nonce-3", reportPath, now.Add(4*time.Minute)); err == nil {
		t.Fatal("revoked device submitted a report")
	}
}

func TestScheduleDueAvoidsDuplicateJobs(t *testing.T) {
	now := time.Now().UTC()
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", "token", "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	st.ScheduleDue(now)
	st.ScheduleDue(now)
	if len(st.Jobs) != 1 {
		t.Fatalf("duplicate jobs queued: %+v", st.Jobs)
	}
	st.RunQueued(context.Background(), now)
	if st.Jobs[0].Status != "offline" || st.Devices[0].LastVerdict != "" {
		t.Fatalf("offline job changed verdict: job=%+v device=%+v", st.Jobs[0], st.Devices[0])
	}
}
