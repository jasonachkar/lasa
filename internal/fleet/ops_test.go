package fleet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestFleetRejectsReplayExpiredRevokedAndKeepsVerdictWhenUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "host.json")
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	token, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", token, "24h", 24*time.Hour, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	kp, err := evidence.GenerateKeyPair("fleet-host", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BindIdentity("host:srv-1", kp.Record); err != nil {
		t.Fatal(err)
	}
	writeSignedHostReport(t, reportPath, "host:srv-1", "scan-1", "FAIL", now.Add(-time.Hour), kp)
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
	hostJobs, healthJobs := 0, 0
	for _, job := range st.Jobs {
		switch job.Kind {
		case "host_assess":
			hostJobs++
		case "health":
			healthJobs++
		}
	}
	if hostJobs != 1 || healthJobs != 1 {
		t.Fatalf("duplicate jobs queued: %+v", st.Jobs)
	}
	st.RunQueued(context.Background(), now)
	if st.Devices[0].LastVerdict != "" {
		t.Fatalf("offline job changed verdict: jobs=%+v device=%+v", st.Jobs, st.Devices[0])
	}
}

func TestSubmitReportRejectsCrossHostAndUnsignedReports(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	token, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", token, "24h", 24*time.Hour, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	kp, err := evidence.GenerateKeyPair("fleet-host", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BindIdentity("host:srv-1", kp.Record); err != nil {
		t.Fatal(err)
	}

	unsigned := filepath.Join(dir, "unsigned.json")
	if err := os.WriteFile(unsigned, unsignedHostReport("host:srv-1", "scan-unsigned", now.Add(-time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SubmitReport("host:srv-1", token, "nonce-unsigned", unsigned, now); err == nil {
		t.Fatal("unsigned host report accepted from enrollment token alone")
	}

	other := filepath.Join(dir, "other.json")
	writeSignedHostReport(t, other, "host:other", "scan-other", "FAIL", now.Add(-time.Hour), kp)
	if err := st.SubmitReport("host:srv-1", token, "nonce-cross", other, now); err == nil {
		t.Fatal("report from a different host identity was accepted")
	}

	wrongKey, err := evidence.GenerateKeyPair("impostor", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(dir, "forged.json")
	writeSignedHostReport(t, forged, "host:srv-1", "scan-forged", "PASS", now.Add(-time.Hour), wrongKey)
	if err := st.SubmitReport("host:srv-1", token, "nonce-forged", forged, now); err == nil {
		t.Fatal("report signed by an unbound key was accepted")
	}

	good := filepath.Join(dir, "good.json")
	writeSignedHostReport(t, good, "host:srv-1", "scan-good", "FAIL", now.Add(-30*time.Minute), kp)
	if err := st.SubmitReport("host:srv-1", token, "nonce-good", good, now); err != nil {
		t.Fatalf("signed bound report rejected: %v", err)
	}
	if st.Devices[0].LastVerdict != "FAIL" {
		t.Fatalf("expected FAIL after authenticated report, got %s", st.Devices[0].LastVerdict)
	}
}

func TestRunQueuedDoesNotRefreshFreshnessFromStaleReport(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	token, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", token, "24h", 720*time.Hour, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	kp, err := evidence.GenerateKeyPair("fleet-host", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BindIdentity("host:srv-1", kp.Record); err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(dir, "host.json")
	writeSignedHostReport(t, reportPath, "host:srv-1", "scan-1", "FAIL", now.Add(-time.Hour), kp)
	if err := st.SubmitReport("host:srv-1", token, "nonce-1", reportPath, now); err != nil {
		t.Fatal(err)
	}
	assessed := st.Devices[0].LastAssessedAt
	later := now.Add(80 * time.Hour)
	st.ScheduleDue(later)
	st.RunQueued(context.Background(), later)
	if st.Devices[0].LastVerdict != "FAIL" {
		t.Fatal("unavailable or stale reassessment resolved a previous FAIL")
	}
	if !st.Devices[0].LastAssessedAt.Equal(assessed) {
		t.Fatal("rereading a stale report refreshed assessment time")
	}
}

func TestDeviceCollectionFailureKeepsPreviousVerdict(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("fw-1", netsec.AssetFirewall, "org:prod", "token", "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAssessment("fw-1", "FAIL", now); err != nil {
		t.Fatal(err)
	}
	st.ScheduleDue(now.Add(25 * time.Hour))
	st.RunQueuedCollect(context.Background(), now.Add(25*time.Hour), func(context.Context, EnrolledDevice) (string, error) {
		return "PASS", fmt.Errorf("provider unavailable")
	})
	if st.Devices[0].LastVerdict != "FAIL" {
		t.Fatal("collector failure resolved a previous finding")
	}
}

func TestScheduleDueQueuesHealthJobs(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:prod", "token", "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	st.ScheduleDue(now)
	found := false
	for _, job := range st.Jobs {
		if job.Kind == "health" && job.AssetID == "host:srv-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("health job was not queued: %+v", st.Jobs)
	}
}
