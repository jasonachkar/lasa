//go:build linux

package remediation

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	fscollector "github.com/jasonachkar/lasa/internal/collector/filesystem"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"golang.org/x/sys/unix"
)

// TestNativeCollectorBackedFixtureAuthenticatedVerification drives verification
// from a real filesystem collector inventory with a manually constructed
// execution journal. This is NOT a native ApplyPlan/Verify/Rollback end-to-end
// acceptance test; see TestNativeAuthenticatedRemediationE2E for that path.
func TestNativeCollectorBackedFixtureAuthenticatedVerification(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "world-writable.conf")
	if err := os.WriteFile(target, []byte("fixture\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(target, 0o666)

	cfg := config.Default()
	cfg.Roots = []string{root}
	batch := (fscollector.Collector{Config: cfg}).Collect(context.Background())
	if len(batch.Files) == 0 {
		t.Fatal("native filesystem collector returned no files")
	}
	var f *domain.File
	for i := range batch.Files {
		if filepath.Clean(batch.Files[i].Path) == filepath.Clean(target) {
			f = &batch.Files[i]
			break
		}
	}
	if f == nil {
		t.Fatalf("collector did not inventory target %s: %+v", target, batch.Files)
	}
	hasACLObs, hasCapObs, hasMeta := false, false, false
	for _, o := range batch.Observations {
		if o.Subject != f.ID {
			continue
		}
		switch o.Key {
		case "file.metadata":
			hasMeta = true
		case "file.acl_present":
			hasACLObs = true
		case "file.capability":
			hasCapObs = true
		}
	}
	if !hasMeta || !hasACLObs || !hasCapObs {
		t.Fatalf("native collector missing required observations meta=%v acl=%v cap=%v", hasMeta, hasACLObs, hasCapObs)
	}

	now := time.Now().UTC()
	mntNS := f.MountNamespace
	if mntNS == "" {
		mntNS = "mnt:[native-e2e]"
		f.MountNamespace = mntNS
	}
	if f.MountID == 0 {
		t.Fatalf("native collector did not report mount_id on Linux; strict identity regression")
	}
	hostID := "host-native-e2e"
	bootID := "boot-native-e2e"
	before := &domain.Snapshot{
		ScanID: "native-before", Profile: "deep", Completed: now.Add(-2 * time.Minute),
		Host: domain.Host{
			ID: hostID, BootID: bootID, OS: "linux", Scope: "Host Linux scan",
			MountNamespace: mntNS, UserNamespace: "user:[native]", PIDNamespace: "pid:[native]",
		},
		Platform:     &domain.PlatformInfo{Environment: "native"},
		Coverage:     []domain.Coverage{{Collector: "filesystem", Complete: true, Attempted: batch.Coverage.Attempted, Successful: batch.Coverage.Successful}},
		Files:        []domain.File{*f},
		Observations: filterSubjectObservations(batch.Observations, f.ID),
	}
	// Simulate postcondition by cloning with mode bits cleared of group/world write.
	afterFile := *f
	afterFile.Mode = (afterFile.Mode &^ 0o022) | (afterFile.Mode & 0o170000)
	afterObs := rewriteMetadataMode(before.Observations, afterFile.Mode&0o7777, now)
	after := &domain.Snapshot{
		ScanID: "native-after", Profile: "deep", Completed: now,
		Host:         before.Host,
		Platform:     before.Platform,
		Coverage:     before.Coverage,
		Files:        []domain.File{afterFile},
		Observations: afterObs,
	}

	act := Action{
		ID: "REM-NATIVE-1", ControlID: "LASA-FS-003", Domain: "filesystem",
		TargetResource: filepath.Clean(target), TargetNamespace: f.MountNamespace,
		ResourceType: "file", Operation: OpChmodFile, Platform: "linux",
		HasExpectedDevice: true, ExpectedDevice: f.Device,
		HasExpectedInode: true, ExpectedInode: f.Inode,
		HasExpectedMountID: f.MountID != 0, ExpectedMountID: f.MountID,
		HasExpectedFSType: f.FSType != 0, ExpectedFSType: f.FSType,
		HasExpectedUID: true, ExpectedUID: f.UID,
		HasExpectedGID: true, ExpectedGID: f.GID,
		HasExpectedMode: true, ExpectedBeforeMode: f.Mode & 0o7777,
		ProposedMode: afterFile.Mode & 0o7777,
	}
	act.TargetNamespace = mntNS
	before.Files[0].MountNamespace = mntNS
	after.Files[0].MountNamespace = mntNS
	check := VerifyPlannedResourceState(before, after, act)
	if !check.ExactPostconditionMatch {
		t.Fatalf("native collector-backed exact postcondition failed: %+v", check)
	}

	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kp, err := evidence.InitSigningIdentity(keyDir, "native-e2e", false, now)
	if err != nil {
		t.Fatal(err)
	}
	scope := HostBinding{
		HostID: hostID, BootID: bootID, MountNamespace: mntNS,
		UserNamespace: "user:[native]", PIDNamespace: "pid:[native]",
	}
	j := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", JournalID: "journal-native",
		PlanDigest: "native-plan", SnapshotEvidenceDigest: "native-snap",
		HostID: hostID, BootID: bootID,
		StartedAt: now.Add(-time.Minute), UpdatedAt: now,
	}
	rec := ExecutionRecord{
		ActionID: act.ID, ExecutionID: "exec-native", AttemptID: "exec-native",
		Operation: act.Operation, TargetResource: act.TargetResource, ResourceType: "file",
		Status:     "applied_verified",
		BeforeMode: fmt.Sprintf("%04o", act.ExpectedBeforeMode),
		AfterMode:  fmt.Sprintf("%04o", act.ProposedMode),
		Timestamp:  now.Add(-30 * time.Second),
		HasDevice:  true, Device: f.Device, HasInode: true, Inode: f.Inode,
		HasMountID: f.MountID != 0, MountID: f.MountID,
		HasFSMagic: f.FSType != 0, FSMagic: f.FSType,
		HasUID: true, UID: f.UID, HasGID: true, GID: f.GID,
		MutationAttemptedAt: now.Add(-30 * time.Second), MutationVerifiedAt: now.Add(-30 * time.Second),
	}
	for _, st := range []string{"pending", "preconditions_verified", "recovery_persisted", "mutation_intent", "mutation_attempted", "mutation_verified"} {
		rec.State = st
		if err := appendSignedLifecycleEvent(&j, rec, kp, now.Add(time.Duration(len(j.Events))*time.Second), scope); err != nil {
			t.Fatal(err)
		}
	}
	j.Records = []ExecutionRecord{rec}
	env, err := signJournalEnvelope(kp, j, hostID, now, j.LifecycleHeadSequence, j.LifecycleHeadDigest)
	if err != nil {
		t.Fatal(err)
	}
	j.EvidenceEnvelope = &env
	ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp.Record}}
	auth, vr, err := AuthenticateJournal(j, ts)
	if err != nil || !vr.Trusted {
		t.Fatalf("native authenticated journal failed: %v %+v", err, vr)
	}
	if len(auth.Events) == 0 {
		t.Fatal("expected lifecycle events on authenticated native journal")
	}
}

func filterSubjectObservations(obs []domain.Observation, subject string) []domain.Observation {
	var out []domain.Observation
	for _, o := range obs {
		if o.Subject == subject {
			out = append(out, o)
		}
	}
	return out
}

func rewriteMetadataMode(obs []domain.Observation, mode uint32, at time.Time) []domain.Observation {
	out := make([]domain.Observation, len(obs))
	copy(out, obs)
	for i := range out {
		out[i].At = at
		if out[i].Key == "file.metadata" {
			// Preserve inode/device/uid/gid tokens when present; always rewrite mode prefix.
			out[i].Value = fmt.Sprintf("mode=%#o", mode) + stripModePrefix(out[i].Value)
		}
	}
	return out
}

func stripModePrefix(v string) string {
	// Keep trailing " uid=... inode=..." portion when collector used that format.
	for i := 0; i < len(v); i++ {
		if v[i] == ' ' {
			return v[i:]
		}
	}
	return ""
}
