package fleet

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestInitRotateDoctorAndBindIntegration(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "fleet", "state.json")
	if err := Init(context.Background(), path, "org:lab", now); err != nil {
		t.Fatal(err)
	}
	if err := Init(context.Background(), path, "org:lab", now); err == nil {
		t.Fatal("second init replaced an existing registry")
	}
	st, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.OrganizationScope != "org:lab" {
		t.Fatalf("unexpected scope %q", st.OrganizationScope)
	}
	token, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("fw-1", netsec.AssetFirewall, "org:lab", token, "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.BindIntegration("fw-1", "opnsense-api", "https://fw.example:443", "LASA_FW_KEY", "LASA_FW_USER", "", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if st.Devices[0].ProviderID != "opnsense-api" || st.Devices[0].CredentialEnv != "LASA_FW_KEY" {
		t.Fatalf("integration binding not stored: %+v", st.Devices[0])
	}
	if err := st.BindIntegration("missing", "https-readonly", "https://x", "K", "", "", nil); err == nil {
		t.Fatal("missing device accepted an integration")
	}
	rotated, err := IssueOneTimeCredential()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Rotate("fw-1", rotated, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if st.Devices[0].AuthFingerprint != FingerprintCredential(rotated) || st.Devices[0].CredentialGeneration != 1 {
		t.Fatalf("rotation did not replace the fingerprint: %+v", st.Devices[0])
	}
	if err := st.Rotate("missing", rotated, now); err == nil {
		t.Fatal("rotation succeeded for an unknown device")
	}
	if err := st.Rotate("fw-1", "", now); err == nil {
		t.Fatal("empty rotation credential accepted")
	}
	if err := st.Revoke("fw-1", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.Rotate("fw-1", token, now.Add(3*time.Minute)); err == nil {
		t.Fatal("revoked device credential was rotated")
	}
	if err := st.BindIntegration("fw-1", "opnsense-api", "https://fw.example:443", "LASA_FW_KEY", "", "", nil); err == nil {
		t.Fatal("revoked device accepted a new integration")
	}
	notes := st.Doctor(now.Add(3 * time.Minute))
	if len(notes) == 0 || notes[0] != "fw-1: revoked" {
		t.Fatalf("doctor missed revocation: %v", notes)
	}
}

func TestDoctorReportsExpiryFreshnessAndEmptyRegistry(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	empty := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if notes := empty.Doctor(now); len(notes) != 1 {
		t.Fatalf("empty registry doctor: %v", notes)
	}
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("host:a", netsec.AssetLinuxServer, "org:lab", "token-a", "24h", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("host:b", netsec.AssetLinuxServer, "org:lab", "token-b", "24h", 10*24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("host:c", netsec.AssetLinuxServer, "org:lab", "token-c", "24h", 40*24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("host:d", netsec.AssetLinuxServer, "org:lab", "token-d", "24h", 40*24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAssessment("host:c", "PASS", now); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkUnavailable("host:d", "offline", now); err != nil {
		t.Fatal(err)
	}
	notes := st.Doctor(now.Add(2 * time.Hour))
	joined := ""
	for _, n := range notes {
		joined += n + "\n"
	}
	for _, want := range []string{"host:a: enrollment credential expired", "host:b: enrollment credential expires soon", "host:c: healthy", "host:d: unavailable; previous findings retained"} {
		if !containsLine(notes, want) {
			t.Fatalf("doctor missing %q in %s", want, joined)
		}
	}
	stale := st.Doctor(now.Add(80 * time.Hour))
	if !containsLine(stale, "host:c: assessment evidence stale") {
		t.Fatalf("stale host was not diagnosed: %v", stale)
	}
}

func TestBindIdentityRejectsInvalidKeysAndRevokedDevices(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("host:srv-1", netsec.AssetLinuxServer, "org:lab", "token", "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	kp, err := evidence.GenerateKeyPair("fleet-host", now)
	if err != nil {
		t.Fatal(err)
	}
	bad := kp.Record
	bad.PublicKey = "00"
	if err := st.BindIdentity("host:srv-1", bad); err == nil {
		t.Fatal("short public key accepted")
	}
	bad = kp.Record
	bad.Algorithm = "rsa"
	if err := st.BindIdentity("host:srv-1", bad); err == nil {
		t.Fatal("unsupported algorithm accepted")
	}
	bad = kp.Record
	bad.KeyID = "ed25519:deadbeef"
	if err := st.BindIdentity("host:srv-1", bad); err == nil {
		t.Fatal("mismatched key_id accepted")
	}
	bad = kp.Record
	bad.Revoked = true
	if err := st.BindIdentity("host:srv-1", bad); err == nil {
		t.Fatal("revoked identity key accepted")
	}
	if err := st.BindIdentity("missing", kp.Record); err == nil {
		t.Fatal("identity bound to a missing device")
	}
	if err := st.Revoke("host:srv-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.BindIdentity("host:srv-1", kp.Record); err == nil {
		t.Fatal("revoked device accepted an identity key")
	}
}

func TestRunQueuedCollectAssessesAuthorizedDevicesAndRetainsFailures(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("fw-1", netsec.AssetFirewall, "org:lab", "token", "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	st.ScheduleDue(now)
	st.RunQueued(context.Background(), now)
	st.RunQueuedCollect(context.Background(), now, nil)
	awaiting := false
	for _, job := range st.Jobs {
		if job.Kind == "device_assess" && job.Status == "awaiting_collection" {
			awaiting = true
		}
	}
	if !awaiting {
		t.Fatalf("nil collector should leave collection queued: %+v", st.Jobs)
	}
	st.RunQueuedCollect(context.Background(), now.Add(-time.Hour), func(context.Context, EnrolledDevice) (string, error) {
		t.Fatal("collector ran before the job was due")
		return "PASS", nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st.Jobs = []Job{{ID: "fw-1:device_assess:1", AssetID: "fw-1", Kind: "device_assess", Status: "awaiting_collection", DueAt: now}}
	st.RunQueuedCollect(ctx, now, func(context.Context, EnrolledDevice) (string, error) {
		t.Fatal("canceled collection still ran")
		return "PASS", nil
	})
	if st.Jobs[0].Status != "canceled" {
		t.Fatalf("canceled job status %s", st.Jobs[0].Status)
	}
	st.Jobs = []Job{{ID: "fw-1:device_assess:2", AssetID: "fw-1", Kind: "device_assess", Status: "awaiting_collection", DueAt: now}}
	if err := st.RecordAssessment("fw-1", "FAIL", now); err != nil {
		t.Fatal(err)
	}
	st.RunQueuedCollect(context.Background(), now.Add(time.Minute), func(context.Context, EnrolledDevice) (string, error) {
		return "", nil
	})
	if st.Devices[0].LastVerdict != "INCONCLUSIVE" {
		t.Fatalf("empty provider verdict became %s", st.Devices[0].LastVerdict)
	}
	if st.Jobs[0].Status != "completed" {
		t.Fatalf("successful collection left job %s", st.Jobs[0].Status)
	}
	st.CompleteAwaiting("fw-1")
	if d := retryBackoff(0); d < time.Second {
		t.Fatalf("retry backoff too small: %s", d)
	}
	if d := retryBackoff(20); d < 256*time.Second || d > maxRetryBackoff+maxRetryBackoff/2 {
		t.Fatalf("retry backoff out of range: %s", d)
	}
}

func TestRunQueuedCollectRejectsRevokedEnrollment(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st := State{Schema: StateSchema, UpdatedAt: now, Settings: defaultSettings()}
	if err := st.Enroll("fw-1", netsec.AssetFirewall, "org:lab", "token", "24h", 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := st.Revoke("fw-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	st.Jobs = []Job{{ID: "fw-1:device_assess:1", AssetID: "fw-1", Kind: "device_assess", Status: "awaiting_collection", DueAt: now}}
	st.RunQueuedCollect(context.Background(), now.Add(2*time.Minute), func(context.Context, EnrolledDevice) (string, error) {
		t.Fatal("revoked device was collected")
		return "PASS", nil
	})
	if st.Jobs[0].Status != "rejected" {
		t.Fatalf("revoked collection status %s", st.Jobs[0].Status)
	}
}

func containsLine(notes []string, want string) bool {
	for _, n := range notes {
		if n == want {
			return true
		}
	}
	return false
}
