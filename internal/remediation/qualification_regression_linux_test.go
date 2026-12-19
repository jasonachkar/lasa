//go:build linux

package remediation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

func TestMultiKeyTrustStoreSpliceRejected(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	k1, err := evidence.GenerateKeyPair("key-1", now)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := evidence.GenerateKeyPair("key-2", now)
	if err != nil {
		t.Fatal(err)
	}
	ts := evidence.TrustStore{
		Schema: "lasa.evidence-trust-store/v1",
		Keys:   []evidence.PublicKeyRecord{k1.Record, k2.Record},
	}

	ev1 := ExecutionLifecycleEvent{
		Schema: LifecycleEventSchemaV1, JournalID: "j-splice", ActionID: "a-1",
		ExecutionID: "exec-1", AttemptID: "att-1", Sequence: 1,
		State: "mutation_intent", HostID: "h1", BootID: "b1", RecordedAt: now,
		TargetResource: "/etc/systemd/system/app.service",
	}
	env1, err := evidence.SignPayload(k1, evidence.PayloadJournalEvent, ev1, "h1", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	ev1.EvidenceEnvelope = &env1
	d1, err := LifecycleEventDigest(ev1)
	if err != nil {
		t.Fatal(err)
	}

	// Attacker signs event 2 using another trusted key (k2) without successor authorization.
	ev2 := ExecutionLifecycleEvent{
		Schema: LifecycleEventSchemaV1, JournalID: "j-splice", ActionID: "a-1",
		ExecutionID: "exec-1", AttemptID: "att-1", Sequence: 2,
		PreviousEventDigest: d1,
		State:               "mutation_attempted", HostID: "h1", BootID: "b1", RecordedAt: now.Add(time.Second),
		TargetResource: "/etc/systemd/system/app.service",
	}
	env2, err := evidence.SignPayload(k2, evidence.PayloadJournalEvent, ev2, "h1", now.Add(time.Second), 2, d1)
	if err != nil {
		t.Fatal(err)
	}
	ev2.EvidenceEnvelope = &env2

	err = AuthenticateLifecycleEvents([]ExecutionLifecycleEvent{ev1, ev2}, ts)
	if err == nil {
		t.Fatal("multi-key splice without successor authorization MUST fail authentication")
	}
	if !strings.Contains(err.Error(), "signer discontinuity") {
		t.Fatalf("expected signer discontinuity error, got %v", err)
	}
}

func TestUnscopedSuccessorAuthorizationRejected(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	k1, err := evidence.GenerateKeyPair("k1", now)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := evidence.GenerateKeyPair("k2", now)
	if err != nil {
		t.Fatal(err)
	}
	ts := evidence.TrustStore{
		Schema: "lasa.evidence-trust-store/v1",
		Keys:   []evidence.PublicKeyRecord{k1.Record, k2.Record},
	}
	scope := HostBinding{HostID: "h1", BootID: "b1"}
	j := ExecutionJournal{JournalID: "j1", HostID: "h1", BootID: "b1"}

	cases := []struct {
		name string
		auth SuccessorAuthorization
	}{
		{
			name: "missing_journal_id",
			auth: SuccessorAuthorization{
				Schema: SuccessorAuthSchemaV1, HostID: "h1", BootID: "b1",
				OriginalKeyID: k1.Record.KeyID, SuccessorKeyID: k2.Record.KeyID,
				IssuedAt: now, ExpiresAt: now.Add(time.Hour),
			},
		},
		{
			name: "missing_boot_id",
			auth: SuccessorAuthorization{
				Schema: SuccessorAuthSchemaV1, JournalID: "j1", HostID: "h1",
				OriginalKeyID: k1.Record.KeyID, SuccessorKeyID: k2.Record.KeyID,
				IssuedAt: now, ExpiresAt: now.Add(time.Hour),
			},
		},
		{
			name: "zero_expires_at",
			auth: SuccessorAuthorization{
				Schema: SuccessorAuthSchemaV1, JournalID: "j1", HostID: "h1", BootID: "b1",
				OriginalKeyID: k1.Record.KeyID, SuccessorKeyID: k2.Record.KeyID,
				IssuedAt: now,
			},
		},
		{
			name: "expired_authorization",
			auth: SuccessorAuthorization{
				Schema: SuccessorAuthSchemaV1, JournalID: "j1", HostID: "h1", BootID: "b1",
				OriginalKeyID: k1.Record.KeyID, SuccessorKeyID: k2.Record.KeyID,
				IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.auth
			env, err := evidence.SignPayload(k1, evidence.PayloadSuccessorAuth, a, "h1", now, 0, "")
			if err != nil {
				t.Fatal(err)
			}
			a.EvidenceEnvelope = &env
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(t.TempDir(), tc.name+".json")
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			err = ValidateSuccessorAuthorization(p, k1.Record.KeyID, k2.Record.KeyID, j, scope, ts)
			if err == nil {
				t.Fatalf("case %s: expected ValidateSuccessorAuthorization to reject unscoped/expired auth", tc.name)
			}
		})
	}
}

func TestCrashRecoveryMutationAttemptedAndRollbackFailed(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	target := filepath.Join(root, "app.service")
	if err := os.WriteFile(target, []byte("[Unit]\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(target, 0o666)
	var st unix.Stat_t
	if err := unix.Lstat(target, &st); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	var stfs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &stfs); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	mountID, merr := readFDInfoMountID(int(f.Fd()))
	_ = f.Close()
	if merr != nil {
		t.Fatal(merr)
	}

	host := HostBinding{
		HostID: "h-crash", BootID: "b-crash",
		MountNamespace: "mnt:[1]", UserNamespace: "user:[1]", PIDNamespace: "pid:[1]",
		EffectiveUID: os.Geteuid(),
	}
	pol := TrustedOperationPolicy{
		AllowedRoot:      root,
		AllowTestSandbox: true,
	}

	makeFixture := func(t *testing.T, jid, actID string, states []string) (string, string) {
		t.Helper()
		recDir := filepath.Join(t.TempDir(), "rec")
		_ = os.MkdirAll(recDir, 0o700)
		_ = unix.Chmod(recDir, 0o700)
		bName := "rollback-" + actID + ".json"
		jName := "journal-" + jid + ".json"

		b := RollbackBundle{
			Schema: RollbackBundleSchemaV2, JournalFile: jName, JournalID: jid,
			PlanDigest: "plan-digest-1", ActionID: actID, ExecutionID: "exec-1", AttemptID: "att-1",
			ControlID: "LASA-FS-002", ResourceCategory: "sensitive_file", Operation: OpChmodFile,
			HostID: host.HostID, BootID: host.BootID,
			MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
			TargetPath: target, Inode: st.Ino, Device: uint64(st.Dev), FSMagic: int64(stfs.Type), MountID: mountID,
			UID: st.Uid, GID: st.Gid, OriginalMode: 0o666, AppliedMode: 0o644,
			State: "active", CreatedAt: now,
		}
		dig, err := b.ComputeBundleDigest()
		if err != nil {
			t.Fatal(err)
		}
		b.BundleDigest = dig
		bRaw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}

		j := ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", JournalID: jid, PlanDigest: b.PlanDigest,
			HostID: host.HostID, BootID: host.BootID,
			StartedAt: now, UpdatedAt: now,
			Records: []ExecutionRecord{{
				ActionID: actID, ExecutionID: b.ExecutionID, AttemptID: b.AttemptID,
				Operation:      b.Operation,
				TargetResource: target, State: states[len(states)-1], Status: states[len(states)-1],
				RollbackBundle: bName, BundleDigest: dig,
				BeforeMode: "0666", AfterMode: "0644", Timestamp: now,
			}},
		}
		prevDig := ""
		for i, s := range states {
			ev := ExecutionLifecycleEvent{
				Schema: LifecycleEventSchemaV1, JournalID: jid,
				ExecutionID: b.ExecutionID, AttemptID: b.AttemptID, ActionID: actID,
				Sequence: uint64(i + 1), PreviousEventDigest: prevDig,
				PlanDigest: b.PlanDigest, HostID: host.HostID, BootID: host.BootID,
				MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
				State: s, RecordedAt: now.Add(time.Duration(i+1) * time.Second),
				TargetResource: target, ResourceType: b.ResourceCategory, Operation: b.Operation,
				HasDevice: true, Device: b.Device, HasInode: true, Inode: b.Inode,
				HasMountID: true, MountID: b.MountID, HasFSMagic: true, FSMagic: b.FSMagic,
				HasUID: true, UID: b.UID, HasGID: true, GID: b.GID,
				BeforeMode: "0666", AfterMode: "0644", BundleDigest: dig, BundleFile: bName,
			}
			d, err := LifecycleEventDigest(ev)
			if err != nil {
				t.Fatalf("digest event %s: %v", s, err)
			}
			prevDig = d
			j.Events = append(j.Events, ev)
			j.LifecycleHeadSequence = ev.Sequence
			j.LifecycleHeadDigest = d
		}
		jRaw, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := storage.OpenState(recDir)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		if err := rs.AtomicFile(bName, bRaw); err != nil {
			t.Fatal(err)
		}
		if err := rs.AtomicFile(jName, jRaw); err != nil {
			t.Fatal(err)
		}
		return recDir, filepath.Join(recDir, bName)
	}

	// Case 1: Crash during mutation_attempted with unchanged on-disk mode (0666).
	recDir1, bundlePath1 := makeFixture(t, "j-att-1", "act-att-1", []string{
		"pending", "preconditions_verified", "recovery_persisted", "mutation_intent", "mutation_attempted",
	})
	rec1, err := RollbackWithOptions(bundlePath1, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir1, Policy: pol,
		Now: func() time.Time { return now.Add(30 * time.Second) },
	})
	if err != nil {
		t.Fatalf("crash recovery from mutation_attempted failed: %v", err)
	}
	if rec1.State != "mutation_never_occurred" {
		t.Fatalf("expected state=mutation_never_occurred, got %+v", rec1)
	}

	// Case 2: Crash during rollback_failed after on-disk mode was already restored (0666).
	recDir2, bundlePath2 := makeFixture(t, "j-rbf-1", "act-rbf-1", []string{
		"pending", "preconditions_verified", "recovery_persisted", "mutation_intent",
		"mutation_attempted", "mutation_verified", "rollback_attempted", "rollback_failed",
	})
	rec2, err := RollbackWithOptions(bundlePath2, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir2, Policy: pol,
		Now: func() time.Time { return now.Add(30 * time.Second) },
	})
	if err != nil {
		t.Fatalf("recovery from rollback_failed wedged instead of reconciling: %v", err)
	}
	if rec2.State != "rollback_verified" {
		t.Fatalf("expected state=rollback_verified after reconciling rollback_failed, got %+v", rec2)
	}
}

func TestVerifyPlanRejectsEmptyActionsAndDigestCoversResourceID(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	kp, err := evidence.GenerateKeyPair("test", now)
	if err != nil {
		t.Fatal(err)
	}
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	if err := evidence.TrustPublicKey(trustDir, kp.Record); err != nil {
		t.Fatal(err)
	}

	before := &domain.Snapshot{
		ScanID: "s-b", Profile: "deep", Completed: now.Add(-2 * time.Minute),
		Host: domain.Host{ID: "h1", BootID: "b1", OS: "linux", MountNamespace: "mnt:[1]", UserNamespace: "user:[1]", PIDNamespace: "pid:[1]"},
	}
	after := &domain.Snapshot{
		ScanID: "s-a", Profile: "deep", Completed: now.Add(-time.Minute),
		Host: before.Host,
	}

	// 1. Empty plan.Actions under --min-assurance authenticated MUST return an error.
	emptyPlan := Plan{
		Schema: "lasa.remediation-plan/v1", CreatedAt: now.Add(-90 * time.Second),
		SnapshotScanID: before.ScanID, SnapshotCompletedAt: before.Completed,
		HostID: "h1", BootID: "b1", Profile: "deep",
	}
	if _, err := VerifyPlanWithOptions(before, after, emptyPlan, VerifyOptions{
		MinAssurance:  "authenticated",
		TrustStoreDir: trustDir,
	}); err == nil {
		t.Fatal("expected VerifyPlanWithOptions to reject empty plan.Actions under MinAssurance=authenticated")
	}

	// 2. SnapshotEvidenceDigest MUST cover Observation.ResourceID.
	s1 := &domain.Snapshot{
		ScanID: "s-d", Host: before.Host,
		Observations: []domain.Observation{{ID: "o1", Subject: "f1", ResourceID: "res-1", Key: "file.metadata", State: domain.Observed, Value: "mode=0644"}},
	}
	s2 := &domain.Snapshot{
		ScanID: "s-d", Host: before.Host,
		Observations: []domain.Observation{{ID: "o1", Subject: "f1", ResourceID: "res-TAMPERED", Key: "file.metadata", State: domain.Observed, Value: "mode=0644"}},
	}
	d1, err := ComputeSnapshotEvidenceDigest(s1)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := ComputeSnapshotEvidenceDigest(s2)
	if err != nil {
		t.Fatal(err)
	}
	if d1 == d2 {
		t.Fatal("ComputeSnapshotEvidenceDigest must change when Observation.ResourceID is modified")
	}

	// 3. TrustPublicKey refuses silently un-revoking a revoked key.
	if err := evidence.RevokeTrustedKey(trustDir, kp.Record.KeyID, now); err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(trustDir, kp.Record); err == nil {
		t.Fatal("TrustPublicKey must refuse silently un-revoking an already-revoked key")
	}
}

func TestAuthorizedSuccessorRotationPreservesJournalVerification(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	k1, err := evidence.GenerateKeyPair("orig-key", now)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := evidence.GenerateKeyPair("succ-key", now)
	if err != nil {
		t.Fatal(err)
	}
	ts := evidence.TrustStore{
		Schema: "lasa.evidence-trust-store/v1",
		Keys:   []evidence.PublicKeyRecord{k1.Record, k2.Record},
	}

	ev1 := ExecutionLifecycleEvent{
		Schema: LifecycleEventSchemaV1, JournalID: "j-rot", ActionID: "a-1",
		ExecutionID: "exec-1", AttemptID: "att-1", Sequence: 1,
		PlanDigest: "pd-1", SnapshotDigest: "sd-1",
		State: "pending", HostID: "h1", BootID: "b1", RecordedAt: now,
		TargetResource: "/etc/systemd/system/app.service",
	}
	env1, err := evidence.SignPayload(k1, evidence.PayloadJournalEvent, ev1, "h1", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	ev1.EvidenceEnvelope = &env1
	d1, err := LifecycleEventDigest(ev1)
	if err != nil {
		t.Fatal(err)
	}

	ev2 := ExecutionLifecycleEvent{
		Schema: LifecycleEventSchemaV1, JournalID: "j-rot", ActionID: "a-1",
		ExecutionID: "exec-1", AttemptID: "att-1", Sequence: 2,
		PreviousEventDigest: d1,
		PlanDigest:          "pd-1", SnapshotDigest: "sd-1",
		State: "preconditions_verified", HostID: "h1", BootID: "b1", RecordedAt: now.Add(time.Second),
		TargetResource: "/etc/systemd/system/app.service",
	}
	env2, err := evidence.SignPayload(k2, evidence.PayloadJournalEvent, ev2, "h1", now.Add(time.Second), 2, d1)
	if err != nil {
		t.Fatal(err)
	}
	ev2.EvidenceEnvelope = &env2
	d2, err := LifecycleEventDigest(ev2)
	if err != nil {
		t.Fatal(err)
	}

	auth := SuccessorAuthorization{
		Schema: SuccessorAuthSchemaV1, OriginalKeyID: k1.Record.KeyID, SuccessorKeyID: k2.Record.KeyID,
		JournalID: "j-rot", HostID: "h1", BootID: "b1",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	authEnv, err := evidence.SignPayload(k1, evidence.PayloadSuccessorAuth, auth, "h1", now, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	auth.EvidenceEnvelope = &authEnv

	j := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", JournalID: "j-rot",
		PlanDigest: "pd-1", SnapshotEvidenceDigest: "sd-1",
		HostID: "h1", BootID: "b1",
		Events:                  []ExecutionLifecycleEvent{ev1, ev2},
		SuccessorAuthorizations: []SuccessorAuthorization{auth},
		LifecycleHeadSequence:   2,
		LifecycleHeadDigest:     d2,
	}
	if err := ValidateLifecycleHistory(j, LifecycleValidationOptions{
		RequireAuthenticated: true,
		Trust:                ts,
		ExpectedOuterKeyID:   k2.Record.KeyID,
	}); err != nil {
		t.Fatalf("expected authorized successor handoff to validate cleanly, got %v", err)
	}

	// Removing the explicit successor authorization MUST fail immediately.
	j.SuccessorAuthorizations = nil
	if err := ValidateLifecycleHistory(j, LifecycleValidationOptions{
		RequireAuthenticated: true,
		Trust:                ts,
		ExpectedOuterKeyID:   k2.Record.KeyID,
	}); err == nil || !strings.Contains(err.Error(), "signer discontinuity") {
		t.Fatalf("expected signer discontinuity without successor grant, got %v", err)
	}
}
