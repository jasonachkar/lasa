//go:build linux

package remediation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/storage"
)

func TestVerifyRecoveryArtifactStrictFailures(t *testing.T) {
	recoveryDir := filepath.Join(t.TempDir(), "recovery")
	if err := os.MkdirAll(recoveryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(recoveryDir, 0o700)
	st, err := storage.OpenState(recoveryDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	good := RollbackBundle{
		Schema:                 RollbackBundleSchemaV2,
		JournalFile:            "journal-1.json",
		JournalID:              "journal-1",
		PlanDigest:             "plan-digest",
		SnapshotEvidenceDigest: "snap-digest",
		HostID:                 "host-1",
		BootID:                 "boot-1",
		MountNamespace:         "mnt:[1]",
		UserNamespace:          "user:[1]",
		PIDNamespace:           "pid:[1]",
		ActionID:               "REM-1",
		ExecutionID:            "exec-1",
		AttemptID:              "exec-1",
		Operation:              OpChmodFile,
		TargetPath:             "/tmp/x.conf",
		Inode:                  42,
		Device:                 7,
		OriginalMode:           0o666,
		AppliedMode:            0o644,
		State:                  "active",
		CreatedAt:              now,
	}
	dig, err := good.ComputeBundleDigest()
	if err != nil {
		t.Fatal(err)
	}
	good.BundleDigest = dig
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AtomicFile("rollback-good.json", raw); err != nil {
		t.Fatal(err)
	}

	plan := Plan{
		PlanDigest:             "plan-digest",
		SnapshotEvidenceDigest: "snap-digest",
		HostID:                 "host-1",
		BootID:                 "boot-1",
		MountNamespace:         "mnt:[1]",
		UserNamespace:          "user:[1]",
		PIDNamespace:           "pid:[1]",
	}
	act := Action{
		ID: "REM-1", Operation: OpChmodFile, TargetResource: "/tmp/x.conf",
		HasExpectedInode: true, ExpectedInode: 42,
		HasExpectedDevice: true, ExpectedDevice: 7,
		HasExpectedMode: true, ExpectedBeforeMode: 0o666,
		ProposedMode: 0o644,
	}
	rec := ExecutionRecord{
		ActionID: "REM-1", ExecutionID: "exec-1", AttemptID: "exec-1",
		BundleDigest: dig, RollbackBundle: filepath.Join(recoveryDir, "rollback-good.json"),
	}
	journal := ExecutionJournal{JournalID: "journal-1"}

	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, act, rec, journal); err != nil {
		t.Fatalf("expected good bundle to verify: %v", err)
	}
	if err := verifyRecoveryArtifactStrict("", plan, act, rec, journal); err == nil {
		t.Fatal("expected missing recovery dir failure")
	}
	badRec := rec
	badRec.BundleDigest = ""
	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, act, badRec, journal); err == nil {
		t.Fatal("expected missing digest failure")
	}
	missing := rec
	missing.RollbackBundle = filepath.Join(recoveryDir, "missing.json")
	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, act, missing, journal); err == nil {
		t.Fatal("expected missing bundle failure")
	}
	wrongAttempt := rec
	wrongAttempt.AttemptID = "other"
	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, act, wrongAttempt, journal); err == nil {
		t.Fatal("expected wrong attempt failure")
	}
	wrongRes := act
	wrongRes.ExpectedInode = 99
	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, wrongRes, rec, journal); err == nil {
		t.Fatal("expected wrong resource failure")
	}

	mod := good
	mod.OriginalMode = 0o600
	modRaw, err := json.Marshal(mod)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AtomicFile("rollback-mod.json", modRaw); err != nil {
		t.Fatal(err)
	}
	modRec := rec
	modRec.RollbackBundle = filepath.Join(recoveryDir, "rollback-mod.json")
	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, act, modRec, journal); err == nil {
		t.Fatal("expected modified bundle failure")
	}
	mismatch := rec
	mismatch.BundleDigest = "deadbeef"
	if err := verifyRecoveryArtifactStrict(recoveryDir, plan, act, mismatch, journal); err == nil {
		t.Fatal("expected mismatched authenticated recovery reference failure")
	}
}
