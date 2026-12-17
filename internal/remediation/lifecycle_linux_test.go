//go:build linux

package remediation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
)

func TestLifecycleTransitionMatrix(t *testing.T) {
	allowed := [][2]string{
		{"", "pending"},
		{"", "skipped_recommendation_only"},
		{"pending", "preconditions_verified"},
		{"preconditions_verified", "recovery_persisted"},
		{"recovery_persisted", "mutation_intent"},
		{"mutation_intent", "mutation_attempted"},
		{"mutation_attempted", "mutation_verified"},
		{"mutation_verified", "rollback_attempted"},
		{"rollback_attempted", "rollback_verified"},
		{"rollback_attempted", "rollback_failed"},
		{"rollback_failed", "rollback_attempted"},
		{"mutation_intent", "mutation_never_occurred"},
		{"mutation_intent", "recovery_required"},
		{"mutation_attempted", "mutation_failed"},
		{"mutation_attempted", "recovery_required"},
		{"recovery_required", "rollback_attempted"},
	}
	for _, tc := range allowed {
		if err := ValidateLifecycleTransition(tc[0], tc[1]); err != nil {
			t.Fatalf("expected allow %q -> %q: %v", tc[0], tc[1], err)
		}
	}
	forbidden := [][2]string{
		{"mutation_verified", "mutation_intent"},
		{"rollback_verified", "mutation_verified"},
		{"mutation_failed", "mutation_verified"},
		{"", "mutation_verified"},
		{"pending", "mutation_verified"},
		{"preconditions_verified", "mutation_verified"},
		{"recovery_persisted", "mutation_verified"},
		{"mutation_intent", "mutation_verified"},
		{"rollback_verified", "rollback_attempted"},
		{"", "preconditions_verified"},
	}
	for _, tc := range forbidden {
		if err := ValidateLifecycleTransition(tc[0], tc[1]); err == nil {
			t.Fatalf("expected forbid %q -> %q", tc[0], tc[1])
		}
	}
}

func TestDirectJumpToMutationVerifiedRejected(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	kp, err := evidence.GenerateKeyPair("life", now)
	if err != nil {
		t.Fatal(err)
	}
	scope := HostBinding{HostID: "host-1", BootID: "boot-1", MountNamespace: "mnt:[1]"}
	j := ExecutionJournal{
		Schema:                 "lasa.remediation-journal/v1",
		JournalID:              "journal-test-1",
		PlanDigest:             "abc",
		SnapshotEvidenceDigest: "snap-abc",
		HostID:                 "host-1",
		BootID:                 "boot-1",
		StartedAt:              now,
	}
	rec := ExecutionRecord{
		ActionID: "A1", ExecutionID: "exec-1", AttemptID: "exec-1",
		Operation: OpChmodFile, TargetResource: "/tmp/x", ResourceType: "file",
		State: "mutation_verified", Timestamp: now,
		HasDevice: true, Device: 1, HasInode: true, Inode: 2,
	}
	if err := appendSignedLifecycleEvent(&j, rec, kp, now, scope); err == nil {
		t.Fatal("expected direct transition to mutation_verified to be rejected")
	}
	if len(j.Events) != 0 {
		t.Fatalf("expected no synthesized events, got %d", len(j.Events))
	}
}

func TestLifecycleEventChainPreviousDigest(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	kp, err := evidence.GenerateKeyPair("life", now)
	if err != nil {
		t.Fatal(err)
	}
	scope := HostBinding{HostID: "host-1", BootID: "boot-1", MountNamespace: "mnt:[1]"}
	j := ExecutionJournal{
		Schema:                 "lasa.remediation-journal/v1",
		JournalID:              "journal-test-1",
		PlanDigest:             "abc",
		SnapshotEvidenceDigest: "snap-abc",
		HostID:                 "host-1",
		BootID:                 "boot-1",
		StartedAt:              now,
	}
	stages := []string{
		"pending",
		"preconditions_verified",
		"recovery_persisted",
		"mutation_intent",
		"mutation_attempted",
		"mutation_verified",
	}
	rec := ExecutionRecord{
		ActionID: "A1", ExecutionID: "exec-1", AttemptID: "exec-1",
		Operation: OpChmodFile, TargetResource: "/tmp/x", ResourceType: "file",
		Timestamp: now, HasDevice: true, Device: 1, HasInode: true, Inode: 2,
		BeforeMode: "0666", AfterMode: "0644", BundleDigest: "bd1",
	}
	for _, st := range stages {
		rec.State = st
		at := now.Add(time.Duration(len(j.Events)) * time.Second)
		if err := appendSignedLifecycleEvent(&j, rec, kp, at, scope); err != nil {
			t.Fatalf("append %s: %v", st, err)
		}
	}
	if len(j.Events) != len(stages) {
		t.Fatalf("expected %d actual events, got %d", len(stages), len(j.Events))
	}
	if j.Events[0].Sequence != 1 || j.Events[0].PreviousEventDigest != "" {
		t.Fatalf("first event malformed: %+v", j.Events[0])
	}
	if j.Events[0].AfterMode != "" || j.Events[0].BundleDigest != "" {
		t.Fatalf("pending event must not carry later after-state: %+v", j.Events[0])
	}
	for i := 1; i < len(j.Events); i++ {
		want, err := LifecycleEventDigest(j.Events[i-1])
		if err != nil {
			t.Fatal(err)
		}
		if j.Events[i].PreviousEventDigest != want {
			t.Fatalf("event[%d] previous digest mismatch", i)
		}
		if j.Events[i].EvidenceEnvelope == nil || j.Events[i].EvidenceEnvelope.PreviousDigest != j.Events[i].PreviousEventDigest {
			t.Fatalf("event[%d] envelope previous digest not bound", i)
		}
	}
	opts := LifecycleValidationOptions{RequireAuthenticated: true, Trust: evidence.TrustStore{
		Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp.Record},
	}}
	j.Records = []ExecutionRecord{rec}
	if err := ValidateLifecycleHistory(j, opts); err != nil {
		t.Fatal(err)
	}

	j.Events[1].PreviousEventDigest = "deadbeef"
	if err := ValidateLifecycleHistory(j, LifecycleValidationOptions{}); err == nil {
		t.Fatal("expected previous digest tamper detection")
	}
}

func TestAuthenticatedLifecycleJournalRoundTrip(t *testing.T) {
	now := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kp, err := evidence.InitSigningIdentity(keyDir, "e2e", false, now)
	if err != nil {
		t.Fatal(err)
	}
	scope := HostBinding{HostID: "host-e2e", BootID: "boot-e2e", MountNamespace: "mnt:[e2e]"}
	j := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", JournalID: "journal-e2e",
		PlanDigest: "plan-digest", SnapshotEvidenceDigest: "snap-digest",
		HostID: "host-e2e", BootID: "boot-e2e",
		StartedAt: now, UpdatedAt: now,
	}
	rec := ExecutionRecord{
		ActionID: "REM-E2E-1", ExecutionID: "exec-e2e", AttemptID: "exec-e2e",
		Operation: OpChmodFile, TargetResource: "/tmp/e2e", ResourceType: "file",
		BeforeMode: "0666", AfterMode: "0644", Timestamp: now,
		HasDevice: true, Device: 1, HasInode: true, Inode: 2,
		MutationAttemptedAt: now, MutationVerifiedAt: now,
	}
	for _, st := range []string{"pending", "preconditions_verified", "recovery_persisted", "mutation_intent", "mutation_attempted", "mutation_verified"} {
		rec.State = st
		rec.Status = "applied_verified"
		if err := appendSignedLifecycleEvent(&j, rec, kp, now.Add(time.Duration(len(j.Events))*time.Second), scope); err != nil {
			t.Fatal(err)
		}
	}
	j.Records = []ExecutionRecord{rec}
	env, err := signJournalEnvelope(kp, j, j.HostID, now, j.LifecycleHeadSequence, j.LifecycleHeadDigest)
	if err != nil {
		t.Fatal(err)
	}
	j.EvidenceEnvelope = &env

	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "journal.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loadedRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var loaded ExecutionJournal
	if err := StrictDecodeJSON(loadedRaw, &loaded); err != nil {
		t.Fatal(err)
	}
	ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp.Record}}
	auth, vr, err := AuthenticateJournal(loaded, ts)
	if err != nil || !vr.Trusted {
		t.Fatalf("authenticate failed: %v %+v", err, vr)
	}
	if len(auth.Events) == 0 || auth.LifecycleHeadDigest == "" {
		t.Fatalf("expected authenticated lifecycle head, got events=%d head=%q", len(auth.Events), auth.LifecycleHeadDigest)
	}
	if err := ValidateLifecycleHistory(auth, LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}); err != nil {
		t.Fatal(err)
	}
}
