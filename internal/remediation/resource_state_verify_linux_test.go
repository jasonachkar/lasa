//go:build linux

package remediation

import (
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestResourceStateVerificationMatrix(t *testing.T) {
	tBefore := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	tAfter := tBefore.Add(5 * time.Minute)
	hostID := "host-rsv-matrix"
	rid := domain.Hash(hostID, "file", "mnt:[1]", "1:100", "/tmp/lasa-matrix-dir")
	policyFP := assessment.ComputePolicyFingerprint("server", "server", nil, nil, tBefore)
	fileID := "f-matrix"

	meta := func(mode uint32) string {
		return fmt.Sprintf("mode=%04o uid=0 gid=0 inode=100 device=1", mode)
	}
	dir := func(mode uint32) domain.File {
		return domain.File{
			ID: fileID, Path: "/tmp/lasa-matrix-dir", Inode: 100, Device: 1,
			Mode: 0o040000 | mode, UID: 0, GID: 0, Kind: "directory",
			ACL: domain.NotObserved, MountNamespace: "mnt:[1]", FSType: 0xef53, MountID: 9,
		}
	}
	mkSnap := func(scan string, completed time.Time, mode uint32, status domain.ControlStatus) *domain.Snapshot {
		f := dir(mode)
		return &domain.Snapshot{
			ScanID: scan, Profile: "deep", Completed: completed,
			Host: domain.Host{
				ID: hostID, BootID: "boot-1", OS: "linux", Scope: "Host Linux scan",
				MountNamespace: "mnt:[1]", UserNamespace: "user:[2]", PIDNamespace: "pid:[3]",
			},
			Platform: &domain.PlatformInfo{Environment: "native"},
			Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
			Files:    []domain.File{f},
			Observations: []domain.Observation{
				domain.Fact(fileID, "file.metadata", meta(mode), "/tmp/lasa-matrix-dir", "filesystem", domain.Observed, completed),
				domain.Fact(fileID, "file.acl_present", "false", "/tmp/lasa-matrix-dir", "filesystem", domain.Observed, completed),
				domain.Fact(fileID, "file.capability", "false", "/tmp/lasa-matrix-dir", "filesystem", domain.Observed, completed),
			},
			Assessment: &domain.BaselineAssessment{
				Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
			},
			ControlResults: []domain.ControlResult{{
				ID: "LASA-FS-004", Status: status,
				ResourceOutcomes: []domain.ResourceOutcome{
					{ResourceID: rid, ResourceType: "directory", ResourceName: "/tmp/lasa-matrix-dir", Status: status},
				},
			}},
		}
	}
	act := Action{
		ID: "REM-MATRIX-1", ControlID: "LASA-FS-004", Domain: "filesystem",
		TargetResource: "/tmp/lasa-matrix-dir", TargetResourceID: rid, TargetNamespace: "mnt:[1]",
		ResourceType: "directory", Operation: OpChmodDir,
		HasExpectedDevice: true, ExpectedDevice: 1,
		HasExpectedInode: true, ExpectedInode: 100,
		HasExpectedMountID: true, ExpectedMountID: 9,
		HasExpectedFSType: true, ExpectedFSType: 0xef53,
		HasExpectedUID: true, ExpectedUID: 0,
		HasExpectedGID: true, ExpectedGID: 0,
		HasExpectedMode: true, ExpectedBeforeMode: 0o777,
		ProposedMode: 0o755,
	}

	t.Run("exact_before_after_modes", func(t *testing.T) {
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if !check.ExactPostconditionMatch || check.PostconditionStatus != PostconditionExactMatch {
			t.Fatalf("got %+v", check)
		}
	})
	t.Run("missing_before_filesystem_record", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Files = nil
		check := VerifyPlannedResourceState(b, mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if check.BeforeStateOK || check.PostconditionStatus == PostconditionExactMatch {
			t.Fatalf("got %+v", check)
		}
	})
	t.Run("missing_after_filesystem_record", func(t *testing.T) {
		a := mkSnap("a", tAfter, 0o755, domain.ControlPass)
		a.Files = nil
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), a, act)
		if check.ExactPostconditionMatch || check.PostconditionStatus == PostconditionExactMatch {
			t.Fatalf("got %+v", check)
		}
	})
	t.Run("missing_before_metadata_observation", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Observations = nil
		check := VerifyPlannedResourceState(b, mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if check.ExactPostconditionMatch {
			t.Fatalf("got %+v", check)
		}
	})
	t.Run("duplicate_filesystem_records", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Files = append(b.Files, b.Files[0])
		check := VerifyPlannedResourceState(b, mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if check.BeforeResolution.Status != ResourceAmbiguous && check.PostconditionStatus != PostconditionIncomparable {
			t.Fatalf("expected ambiguous/incomparable, got %+v", check)
		}
	})
	t.Run("wrong_device", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Files[0].Device = 99
		check := VerifyPlannedResourceState(b, mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if check.BeforeStateOK {
			t.Fatalf("expected before-state failure, got %+v", check)
		}
	})
	t.Run("wrong_inode", func(t *testing.T) {
		a := mkSnap("a", tAfter, 0o755, domain.ControlPass)
		a.Files[0].Inode = 999
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), a, act)
		if check.ExactPostconditionMatch || check.AfterResolution.Status == ResourceFound && check.PostconditionStatus == PostconditionExactMatch {
			t.Fatalf("expected identity failure for wrong inode, got %+v", check)
		}
	})
	t.Run("changed_uid", func(t *testing.T) {
		a := mkSnap("a", tAfter, 0o755, domain.ControlPass)
		a.Files[0].UID = 1
		a.Observations[0] = domain.Fact(fileID, "file.metadata", fmt.Sprintf("mode=%04o uid=1 gid=0 inode=100 device=1", uint32(0o755)), "/tmp/lasa-matrix-dir", "filesystem", domain.Observed, tAfter)
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), a, act)
		if check.ExactPostconditionMatch || (len(check.UnintendedChanges) == 0 && check.PostconditionStatus != PostconditionIncomparable) {
			t.Fatalf("expected unintended uid change or incomparable, got %+v", check)
		}
	})
	t.Run("expected_0755_observed_0700", func(t *testing.T) {
		a := mkSnap("a", tAfter, 0o700, domain.ControlPass)
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), a, act)
		if check.PostconditionStatus != PostconditionImprovedDifferent || check.ExactPostconditionMatch {
			t.Fatalf("expected improved-different, got %+v", check)
		}
	})
	t.Run("expected_0755_observed_0777", func(t *testing.T) {
		a := mkSnap("a", tAfter, 0o777, domain.ControlFail)
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), a, act)
		if check.ExactPostconditionMatch || check.PostconditionStatus == PostconditionExactMatch {
			t.Fatalf("expected non-exact for unchanged insecure mode, got %+v", check)
		}
	})
	t.Run("resource_replaced_same_path", func(t *testing.T) {
		a := mkSnap("a", tAfter, 0o755, domain.ControlPass)
		a.Files[0].Inode = 7777
		a.Files[0].Device = 1
		// Keep path but change identity; resolution with expected inode should fail found/exact.
		check := VerifyPlannedResourceState(mkSnap("b", tBefore, 0o777, domain.ControlFail), a, act)
		if check.ExactPostconditionMatch {
			t.Fatalf("replaced inode must not exact-match, got %+v", check)
		}
	})
	t.Run("missing_collector_coverage", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Coverage = nil
		a := mkSnap("a", tAfter, 0o755, domain.ControlPass)
		a.Coverage = nil
		check := VerifyPlannedResourceState(b, a, act)
		if check.ExactPostconditionMatch {
			t.Fatalf("missing coverage must not exact-match, got %+v", check)
		}
	})
	t.Run("wrong_mount_namespace", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Files[0].MountNamespace = "mnt:[999]"
		check := VerifyPlannedResourceState(b, mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if check.BeforeStateOK && check.ExactPostconditionMatch {
			t.Fatalf("wrong namespace must fail, got %+v", check)
		}
	})
	t.Run("contradictory_metadata", func(t *testing.T) {
		b := mkSnap("b", tBefore, 0o777, domain.ControlFail)
		b.Observations[0] = domain.Fact(fileID, "file.metadata", meta(0o775), "/tmp/lasa-matrix-dir", "filesystem", domain.Observed, tBefore)
		check := VerifyPlannedResourceState(b, mkSnap("a", tAfter, 0o755, domain.ControlPass), act)
		if check.ExactPostconditionMatch {
			t.Fatalf("contradictory metadata must fail, got %+v", check)
		}
	})
}
