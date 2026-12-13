//go:build linux

package remediation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

func TestJournalCorrelationMatrix(t *testing.T) {
	tBefore := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	tPlan := tBefore.Add(1 * time.Minute)
	tExec := tBefore.Add(3 * time.Minute)
	tAfter := tBefore.Add(5 * time.Minute)
	tNow := tBefore.Add(10 * time.Minute)
	hostID := "host-journal-matrix"
	rid := domain.Hash(hostID, "file", "mnt:[1]", "1:100", "/tmp/lasa-jnl-dir")
	policyFP := assessment.ComputePolicyFingerprint("server", "server", nil, nil, tBefore)
	fileID := "f-jnl"

	dir := func(mode uint32) domain.File {
		return domain.File{
			ID: fileID, Path: "/tmp/lasa-jnl-dir", Inode: 100, Device: 1,
			Mode: 0o040000 | mode, UID: 0, GID: 0, Kind: "directory",
			ACL: domain.NotObserved, MountNamespace: "mnt:[1]", FSType: 0xef53, MountID: 9,
		}
	}
	meta := func(mode uint32) string {
		return fmt.Sprintf("mode=%04o uid=0 gid=0 inode=100 device=1", mode)
	}
	mkSnap := func(scan string, completed time.Time, mode uint32, status domain.ControlStatus) *domain.Snapshot {
		return &domain.Snapshot{
			ScanID: scan, Profile: "deep", Completed: completed,
			Host: domain.Host{
				ID: hostID, BootID: "boot-1", OS: "linux", Scope: "Host Linux scan",
				MountNamespace: "mnt:[1]", UserNamespace: "user:[2]", PIDNamespace: "pid:[3]",
			},
			Platform: &domain.PlatformInfo{Environment: "native"},
			Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
			Files:    []domain.File{dir(mode)},
			Observations: []domain.Observation{
				domain.Fact(fileID, "file.metadata", meta(mode), "/tmp/lasa-jnl-dir", "filesystem", domain.Observed, completed),
			},
			Assessment: &domain.BaselineAssessment{
				Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
			},
			ControlResults: []domain.ControlResult{{
				ID: "LASA-FS-004", Status: status,
				ResourceOutcomes: []domain.ResourceOutcome{
					{ResourceID: rid, ResourceType: "directory", ResourceName: "/tmp/lasa-jnl-dir", Status: status},
				},
			}},
		}
	}
	before := mkSnap("scan-b", tBefore, 0o777, domain.ControlFail)
	after := mkSnap("scan-a", tAfter, 0o755, domain.ControlPass)
	dig, _ := ComputeSnapshotEvidenceDigest(before)
	plan := Plan{
		Schema: PlanSchemaVersion, HostID: hostID, BootID: "boot-1", Platform: "linux",
		MountNamespace: "mnt:[1]", UserNamespace: "user:[2]", PIDNamespace: "pid:[3]",
		Profile: "deep", CollectionScope: "Host Linux scan",
		Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
		SnapshotScanID: "scan-b", SnapshotEvidenceDigest: dig, SnapshotCompletedAt: tBefore,
		CreatedAt: tPlan, ExpiresAt: tPlan.Add(24 * time.Hour),
		Actions: []Action{{
			ID: "REM-JNL-1", ControlID: "LASA-FS-004", Domain: "filesystem",
			TargetResource: "/tmp/lasa-jnl-dir", TargetResourceID: rid, TargetNamespace: "mnt:[1]",
			ResourceType: "directory", Operation: OpChmodDir,
			HasExpectedDevice: true, ExpectedDevice: 1, HasExpectedInode: true, ExpectedInode: 100,
			HasExpectedMountID: true, ExpectedMountID: 9, HasExpectedFSType: true, ExpectedFSType: 0xef53,
			HasExpectedUID: true, ExpectedUID: 0, HasExpectedGID: true, ExpectedGID: 0,
			HasExpectedMode: true, ExpectedBeforeMode: 0o777, ProposedMode: 0o755, Platform: "linux",
		}},
	}
	plan.PlanDigest, _ = plan.ComputeDigest()

	baseRec := ExecutionRecord{
		ActionID: "REM-JNL-1", AttemptID: "attempt-1", ExecutionID: "attempt-1",
		Operation: OpChmodDir, TargetResource: "/tmp/lasa-jnl-dir", ResourceType: "directory",
		DryRun: false, State: "mutation_verified", Status: "applied_verified",
		BeforeMode: "0777", AfterMode: "0755", Timestamp: tExec,
		HasDevice: true, Device: 1, HasInode: true, Inode: 100,
		HasMountID: true, MountID: 9, HasFSMagic: true, FSMagic: 0xef53,
		HasUID: true, UID: 0, HasGID: true, GID: 0,
		MutationAttemptedAt: tExec, MutationVerifiedAt: tExec,
	}
	writeJournal := func(t *testing.T, j ExecutionJournal) string {
		t.Helper()
		// Compact marshal preserves signed envelope payload RawMessage bytes.
		raw, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "journal.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	opts := VerifyOptions{Now: func() time.Time { return tNow }}

	t.Run("valid_matching_journal", func(t *testing.T) {
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest,
			SnapshotEvidenceDigest: dig, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec},
		})
		res, err := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if err != nil || len(res) != 1 || res[0].VerificationMode != ModeJournalCorrelated || res[0].ExecutionProvenance != ProvenanceLocalJournal {
			t.Fatalf("got err=%v res=%+v", err, res)
		}
	})
	t.Run("missing_before_mode", func(t *testing.T) {
		rec := baseRec
		rec.BeforeMode = ""
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{rec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected incomparable for missing before mode, got %+v", res)
		}
	})
	t.Run("incorrect_plan_digest", func(t *testing.T) {
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: "deadbeef", HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected incomparable for bad plan digest, got %+v", res)
		}
	})
	t.Run("execution_before_plan_creation", func(t *testing.T) {
		rec := baseRec
		rec.Timestamp = tPlan.Add(-2 * time.Minute)
		rec.MutationAttemptedAt = rec.Timestamp
		rec.MutationVerifiedAt = rec.Timestamp
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: rec.Timestamp, UpdatedAt: rec.Timestamp, Records: []ExecutionRecord{rec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected incomparable for early execution, got %+v", res)
		}
	})
	t.Run("dry_run_journal_rejected", func(t *testing.T) {
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: true, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected dry-run journal rejection, got %+v", res)
		}
	})
	t.Run("unverified_mutation_rejected", func(t *testing.T) {
		rec := baseRec
		rec.State = "mutation_attempted"
		rec.Status = "pending"
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{rec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected unverified mutation rejection, got %+v", res)
		}
	})
	t.Run("rolled_back_not_applied_success", func(t *testing.T) {
		rec := baseRec
		rec.State = "rollback_verified"
		rec.Status = "rolled_back"
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{rec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected rolled-back rejection as applied success, got %+v", res)
		}
	})
	t.Run("duplicate_verified_attempts_ambiguous", func(t *testing.T) {
		rec2 := baseRec
		rec2.AttemptID = "attempt-2"
		rec2.ExecutionID = "attempt-2"
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec, rec2},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected ambiguous duplicate attempts, got %+v", res)
		}
	})
	t.Run("explicit_attempt_selection", func(t *testing.T) {
		rec2 := baseRec
		rec2.AttemptID = "attempt-2"
		rec2.ExecutionID = "attempt-2"
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec, rec2},
		})
		res, err := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, AttemptID: "attempt-2", Now: opts.Now})
		if err != nil || len(res) != 1 || res[0].VerificationMode != ModeJournalCorrelated || res[0].ExecutionAttemptID != "attempt-2" {
			t.Fatalf("expected selected attempt-2, got err=%v res=%+v", err, res)
		}
	})
	t.Run("bundle_without_digest_rejected", func(t *testing.T) {
		rec := baseRec
		rec.RollbackBundle = "/tmp/bundle.json"
		rec.BundleDigest = ""
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{rec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{JournalPath: path, Now: opts.Now})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected missing bundle digest rejection, got %+v", res)
		}
	})
	t.Run("authenticated_trusted_signature", func(t *testing.T) {
		kp, err := evidence.GenerateKeyPair("jnl-test", tNow)
		if err != nil {
			t.Fatal(err)
		}
		j := ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest,
			SnapshotEvidenceDigest: dig, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec},
		}
		env, err := evidence.SignPayload(kp, evidence.PayloadJournal, j, hostID, tExec, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		j.EvidenceEnvelope = &env
		path := writeJournal(t, j)
		pubPath := filepath.Join(t.TempDir(), "pub.json")
		if err := evidence.ExportPublicKey(kp, pubPath); err != nil {
			t.Fatal(err)
		}
		res, err := VerifyPlanWithOptions(before, after, plan, VerifyOptions{
			JournalPath: path, RequireAuthenticated: true, TrustedKeyPath: pubPath, Now: opts.Now,
		})
		if err != nil || len(res) != 1 || res[0].VerificationMode != ModeAuthenticatedProvenance ||
			res[0].ExecutionProvenance != ProvenanceAuthenticated || res[0].Status != VerifyAuthenticated {
			t.Fatalf("expected authenticated provenance, got err=%v res=%+v", err, res)
		}
	})
	t.Run("require_authenticated_unsigned_fails", func(t *testing.T) {
		path := writeJournal(t, ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: hostID, BootID: "boot-1",
			DryRun: false, StartedAt: tExec, UpdatedAt: tExec, Records: []ExecutionRecord{baseRec},
		})
		res, _ := VerifyPlanWithOptions(before, after, plan, VerifyOptions{
			JournalPath: path, RequireAuthenticated: true, TrustedKeyPath: filepath.Join(t.TempDir(), "missing.json"), Now: opts.Now,
		})
		if len(res) != 1 || res[0].Status != VerifyIncomparable {
			t.Fatalf("expected auth failure, got %+v", res)
		}
	})
}
