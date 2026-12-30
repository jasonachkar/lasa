//go:build linux

package remediation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/graph"
	"github.com/jasonachkar/lasa/internal/storage"
)

func makeValidFileMetaValue(f domain.File) string {
	return fmt.Sprintf("mode=%04o uid=%d gid=%d inode=%d device=%d",
		f.Mode&0o7777, f.UID, f.GID, f.Inode, f.Device)
}

func makeObservedFileSnapshot(hostID, bootID, scanID string, at time.Time, f domain.File, ctrlStatus, roStatus domain.ControlStatus) *domain.Snapshot {
	resID := domain.Hash(hostID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), filepath.Clean(f.Path))
	f.ID = resID
	snap := &domain.Snapshot{
		ScanID:    scanID,
		Profile:   "deep",
		Started:   at.Add(-time.Second),
		Completed: at,
		Host: domain.Host{
			ID:             hostID,
			BootID:         bootID,
			OS:             "linux",
			Scope:          "Live host",
			MountNamespace: f.MountNamespace,
			UserNamespace:  "user:[1]",
			PIDNamespace:   "pid:[1]",
		},
		Platform: &domain.PlatformInfo{
			Environment: "vm",
			DistroID:    "ubuntu",
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:                 "server",
			PolicyFingerprint:        "fp-1234567890abcdef",
			PolicyFingerprintVersion: "v1",
		},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Complete: true, Attempted: 1, Successful: 1},
		},
		Files: []domain.File{f},
		Observations: []domain.Observation{
			{Subject: f.ID, ResourceID: f.ID, Key: "file.metadata", Value: makeValidFileMetaValue(f), State: domain.Observed, Collector: "filesystem", At: at},
			{Subject: f.ID, ResourceID: f.ID, Key: "file.acl_present", Value: fmt.Sprintf("%t", f.ACL == domain.Observed), State: domain.Observed, Collector: "filesystem", At: at},
			{Subject: f.ID, ResourceID: f.ID, Key: "file.capability", Value: fmt.Sprintf("%t", strings.TrimSpace(f.Capabilities) != ""), State: domain.Observed, Collector: "filesystem", At: at},
		},
		ControlResults: []domain.ControlResult{
			{
				ID:     "LASA-FS-002",
				Domain: "filesystem",
				Status: ctrlStatus,
				ResourceOutcomes: []domain.ResourceOutcome{
					{ResourceID: resID, ResourceType: "file", ResourceName: f.Path, Status: roStatus},
				},
			},
		},
	}
	return snap
}

func makeBoundPlanAndAction(before *domain.Snapshot, f domain.File, proposedMode uint32, createdAt time.Time) (Plan, Action) {
	resID := domain.Hash(before.Host.ID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), filepath.Clean(f.Path))
	act := Action{
		ID:                 "REM-TEST-1",
		ControlID:          "LASA-FS-002",
		Domain:             "filesystem",
		TargetResource:     filepath.Clean(f.Path),
		TargetResourceID:   resID,
		TargetNamespace:    f.MountNamespace,
		ResourceType:       "file",
		ResourceCategory:   "sensitive_file",
		Operation:          OpChmodFile,
		Executable:         true,
		RecommendationOnly: false,
		RiskTier:           "low",
		Reversible:         true,
		Platform:           "linux",
		HasExpectedDevice:  true,
		ExpectedDevice:     f.Device,
		HasExpectedInode:   true,
		ExpectedInode:      f.Inode,
		HasExpectedMountID: true,
		ExpectedMountID:    f.MountID,
		HasExpectedFSType:  true,
		ExpectedFSType:     f.FSType,
		HasExpectedUID:     true,
		ExpectedUID:        f.UID,
		HasExpectedGID:     true,
		ExpectedGID:        f.GID,
		HasExpectedMode:    true,
		ExpectedBeforeMode: f.Mode & 0o7777,
		ProposedMode:       proposedMode,
	}
	snapDig, _ := ComputeSnapshotEvidenceDigest(before)
	plan := Plan{
		Schema:                   PlanSchemaVersion,
		HostID:                   before.Host.ID,
		BootID:                   before.Host.BootID,
		Platform:                 before.Host.OS,
		MountNamespace:           before.Host.MountNamespace,
		UserNamespace:            before.Host.UserNamespace,
		PIDNamespace:             before.Host.PIDNamespace,
		Profile:                  before.Profile,
		CollectionScope:          before.Host.Scope,
		Baseline:                 before.Assessment.Baseline,
		PolicyFingerprint:        before.Assessment.PolicyFingerprint,
		PolicyFingerprintVersion: before.Assessment.PolicyFingerprintVersion,
		SnapshotScanID:           before.ScanID,
		SnapshotCompletedAt:      before.Completed,
		SnapshotEvidenceDigest:   snapDig,
		CreatedAt:                createdAt,
		ExpiresAt:                createdAt.Add(24 * time.Hour),
		Actions:                  []Action{act},
	}
	plan.PlanDigest, _ = plan.ComputeDigest()
	return plan, act
}

func signSnapshotManifestForTest(t *testing.T, snap *domain.Snapshot, kp *evidence.KeyPair, at time.Time) {
	t.Helper()
	dig, err := ComputeSnapshotEvidenceDigest(snap)
	if err != nil {
		t.Fatal(err)
	}
	fp := ""
	fpv := ""
	if snap.Assessment != nil {
		fp = snap.Assessment.PolicyFingerprint
		fpv = snap.Assessment.PolicyFingerprintVersion
	}
	m := evidence.SnapshotEvidenceManifest{
		Schema:                evidence.SnapshotManifestSchemaV1,
		EvidenceDigest:        dig,
		EvidenceDigestSchema:  SnapshotEvidenceDigestVersion,
		ScanID:                snap.ScanID,
		HostID:                snap.Host.ID,
		BootID:                snap.Host.BootID,
		PolicyFingerprint:     fp,
		PolicyFingerprintVers: fpv,
		CollectionOrigin:      "test",
		SignedAt:              at.UTC(),
	}
	env, err := evidence.SignPayload(kp, evidence.PayloadSnapshotManifest, m, snap.Host.ID, at.UTC(), 0, "")
	if err != nil {
		t.Fatal(err)
	}
	envRaw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	snap.EvidenceManifest = &domain.EvidenceManifest{
		Schema:                m.Schema,
		EvidenceDigest:        m.EvidenceDigest,
		EvidenceDigestSchema:  m.EvidenceDigestSchema,
		ScanID:                m.ScanID,
		HostID:                m.HostID,
		BootID:                m.BootID,
		PolicyFingerprint:     m.PolicyFingerprint,
		PolicyFingerprintVers: m.PolicyFingerprintVers,
		CollectionOrigin:      m.CollectionOrigin,
		SignedAt:              m.SignedAt,
		EvidenceEnvelope:      envRaw,
	}
}

func TestHelpersAndSimulationEdgeCases(t *testing.T) {
	// ParseModeOctal
	for _, tc := range []struct {
		raw  string
		want uint32
		fail bool
	}{
		{"0600", 0o600, false},
		{" 755 ", 0o755, false},
		{"07777", 0o7777, false},
		{"10000", 0, true},
		{"0888", 0, true},
		{"", 0, true},
	} {
		got, err := ParseModeOctal(tc.raw)
		if (err != nil) != tc.fail || (!tc.fail && got != tc.want) {
			t.Fatalf("ParseModeOctal(%q)=(%04o,%v) want (%04o,fail=%v)", tc.raw, got, err, tc.want, tc.fail)
		}
	}

	// inferFindingDomain
	domainCases := map[string]string{
		"LASA-SSH-001":  "ssh",
		"LASA-KRN-001":  "kernel",
		"LASA-NET-001":  "firewall",
		"FIREWALL-001":  "firewall",
		"LASA-PKG-001":  "packages",
		"LASA-SVC-001":  "services",
		"LASA-WKL-001":  "workloads",
		"LASA-TLS-001":  "workloads",
		"LASA-CRED-001": "credentials",
		"LASA-XDOM-001": "cross-domain",
		"OTHER-001":     "host",
	}
	for id, want := range domainCases {
		if got := inferFindingDomain(id); got != want {
			t.Fatalf("inferFindingDomain(%q)=%q want %q", id, got, want)
		}
	}

	// sevWeight, isBuiltinBaseline, shortFP, requiredCollectorForAction
	if sevWeight("critical") != 100 || sevWeight("high") != 70 || sevWeight("medium") != 40 || sevWeight("low") != 15 || sevWeight("info") != 5 {
		t.Fatal("sevWeight mismatch")
	}
	if !isBuiltinBaseline("server") || isBuiltinBaseline("custom-org") {
		t.Fatal("isBuiltinBaseline mismatch")
	}
	if shortFP("short") != "short" || shortFP("0123456789abcdef") != "0123456789ab" {
		t.Fatal("shortFP mismatch")
	}
	for _, tc := range []struct {
		act  Action
		want string
	}{
		{Action{ResourceType: "file"}, "filesystem"},
		{Action{Domain: "filesystem"}, "filesystem"},
		{Action{Domain: "kernel"}, "kernel"},
		{Action{Domain: "ssh"}, "ssh"},
		{Action{Domain: "firewall"}, "firewall"},
		{Action{Domain: "network"}, "network"},
		{Action{Domain: "packages"}, "packages"},
		{Action{Domain: "container"}, "process"},
		{Action{Domain: "unknown"}, ""},
	} {
		if got := requiredCollectorForAction(tc.act); got != tc.want {
			t.Fatalf("requiredCollectorForAction(%+v)=%q want %q", tc.act, got, tc.want)
		}
	}

	// classifyControlTransition
	if _, _, _, _, r, _, restart := classifyControlTransition(domain.ControlResult{Domain: "boot"}); r != "high" || !restart {
		t.Fatal("expected boot control high risk + restart")
	}
	if k, v, _, _, r, _, _ := classifyControlTransition(domain.ControlResult{Domain: "kernel", Expected: "kernel.kptr_restrict = 2"}); k != "kernel.kptr_restrict" || v != "2" || r != "low" {
		t.Fatalf("expected kernel sysctl parse, got k=%q v=%q r=%q", k, v, r)
	}
	if _, _, _, _, r, b, _ := classifyControlTransition(domain.ControlResult{Domain: "misc"}); r != "medium" || b != "low" {
		t.Fatalf("expected default medium/low, got %q/%q", r, b)
	}

	// computeActionScore with regression clamping to 0 and positive write edge delta
	scoreReg := computeActionScore(Action{
		ControlID: "C1",
		Counterfactual: &CounterfactualResult{
			ControlsRegressed: []string{"C2"},
		},
	}, &domain.Snapshot{ControlResults: []domain.ControlResult{{ID: "C1", Severity: "low"}}})
	if scoreReg != 0 {
		t.Fatalf("expected regression score clamped to 0, got %d", scoreReg)
	}
	scorePos := computeActionScore(Action{
		ControlID: "C1", Reversible: true,
		Counterfactual: &CounterfactualResult{
			ControlsResolved:     []string{"C1"},
			AuthzWriteEdgesDelta: -2,
		},
	}, &domain.Snapshot{ControlResults: []domain.ControlResult{{ID: "C1", Severity: "high", Mandatory: true}}})
	if scorePos <= 100 {
		t.Fatalf("expected high score > 100, got %d", scorePos)
	}

	// Simulate nil snapshot & SimulateCounterfactual nil snapshot
	if p := Simulate(nil); p.Schema != PlanSchemaVersion || len(p.Actions) != 0 {
		t.Fatalf("unexpected Simulate(nil): %+v", p)
	}
	if cf := SimulateCounterfactual(nil, Action{}); cf.Outcome != OutcomeUnknownImpact {
		t.Fatalf("unexpected SimulateCounterfactual(nil): %+v", cf)
	}

	// Simulate with offline rootfs, inferred mount ns from processes, search_dir executable + sensitive_file executable & denied + failed controls
	now := time.Now().UTC()
	dirFile := domain.File{
		ID: "f-dir", Path: "/usr/local/bin", Kind: "directory", Mode: posixFileTypeDir | 0o777,
		UID: 0, GID: 0, Device: 10, Inode: 100, MountID: 20, FSType: 0xef53,
		MountNamespace: "mnt:[1]", ACL: domain.NotObserved,
	}
	optFile := domain.File{
		ID: "f-opt", Path: "/opt/svc/app.service", Kind: "service_config", Mode: posixFileTypeReg | 0o666,
		UID: 0, GID: 0, Device: 10, Inode: 101, MountID: 20, FSType: 0xef53,
		MountNamespace: "mnt:[1]", ACL: domain.NotObserved,
	}
	sudoFile := domain.File{
		ID: "f-sudo", Path: "/etc/sudoers", Kind: "sudoers", Mode: posixFileTypeReg | 0o666,
		UID: 0, GID: 0, Device: 10, Inode: 102, MountID: 20, FSType: 0xef53,
		MountNamespace: "mnt:[1]", ACL: domain.NotObserved,
	}
	snapSim := &domain.Snapshot{
		ScanID: "scan-sim", Profile: "deep", Completed: now.Add(-time.Minute),
		Host: domain.Host{
			ID: "h1", BootID: "b1", OS: "linux", Scope: "Offline rootfs scan (/mnt/img)",
			UserNamespace: "user:[1]", PIDNamespace: "pid:[1]",
		},
		Processes: []domain.Process{
			{ID: "p1", Namespaces: map[string]string{"mnt": "mnt:[1]"}},
			{ID: "p2", Namespaces: map[string]string{"mnt": "mnt:[1]"}},
		},
		Assessment: &domain.BaselineAssessment{Baseline: "server"},
		Coverage:   []domain.Coverage{{Collector: "filesystem", Complete: true, Attempted: 1, Successful: 1}},
		Files:      []domain.File{dirFile, optFile, sudoFile},
		Observations: []domain.Observation{
			{Subject: "f-dir", Key: "file.metadata", State: domain.Observed},
			{Subject: "f-opt", Key: "file.metadata", State: domain.Observed},
			{Subject: "f-sudo", Key: "file.metadata", State: domain.Observed},
			{Subject: "h1", Key: "fs.writable_sensitive_count", Value: "2", State: domain.Observed},
			{Subject: "h1", Key: "kernel.kptr_restrict", Value: "0", State: domain.Observed},
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-KRN-001", Domain: "kernel", Title: "kptr", Status: domain.ControlFail, Mandatory: true, Severity: "high", Expected: "kernel.kptr_restrict = 2", Affected: []string{"kernel.kptr_restrict"}},
			{ID: "LASA-SSH-001", Domain: "ssh", Title: "ssh", Status: domain.ControlFail, Severity: "medium"},
		},
	}
	simPlan := SimulateWithOptions(snapSim, SimulateOptions{Now: func() time.Time { return now }})
	if simPlan.OfflineRoot == "" || simPlan.MountNamespace != "mnt:[1]" || len(simPlan.Actions) < 4 {
		t.Fatalf("unexpected simPlan: offline=%q mnt=%q actions=%d", simPlan.OfflineRoot, simPlan.MountNamespace, len(simPlan.Actions))
	}

	// Simulate findings fallback + conflicting process mount namespaces
	snapFindings := &domain.Snapshot{
		ScanID: "scan-find", Profile: "fast", Completed: now.Add(-time.Minute),
		Host: domain.Host{ID: "h1", BootID: "b1", OS: "linux", Scope: "Live host"},
		Processes: []domain.Process{
			{ID: "p1", Namespaces: map[string]string{"mnt": "mnt:[1]"}},
			{ID: "p2", Namespaces: map[string]string{"mnt": "mnt:[2]"}},
		},
		Findings: []domain.Finding{
			{RuleID: "LASA-SSH-001", Title: "root login", Severity: "high", StableSubject: "/etc/ssh/sshd_config"},
			{RuleID: "LASA-PKG-002", Title: "suppressed", Severity: "low", Suppressed: true},
		},
	}
	fPlan := Simulate(snapFindings)
	if fPlan.MountNamespace != "" || len(fPlan.Actions) != 1 || fPlan.Actions[0].Domain != "ssh" {
		t.Fatalf("unexpected findings plan: mnt=%q actions=%+v", fPlan.MountNamespace, fPlan.Actions)
	}

	// applyResourceTransition edge cases: missing dev/ino, wrong ns, duplicate match, incomplete fs coverage, kernel sysctl
	if ok, _ := applyResourceTransition(snapSim, Action{Operation: OpChmodFile}); ok {
		t.Fatal("expected false when dev/ino missing")
	}
	if ok, _ := applyResourceTransition(snapSim, Action{Operation: OpChmodFile, TargetResource: optFile.Path, ExpectedDevice: optFile.Device, ExpectedInode: optFile.Inode, TargetNamespace: "mnt:[other]"}); ok {
		t.Fatal("expected false when namespace differs")
	}
	incompSnap := cloneSnapshot(snapSim)
	incompSnap.Coverage = []domain.Coverage{{Collector: "filesystem", Complete: false}}
	if ok, rem := applyResourceTransition(&incompSnap, Action{Operation: OpChmodFile, TargetResource: optFile.Path, ExpectedDevice: optFile.Device, ExpectedInode: optFile.Inode, TargetNamespace: "mnt:[1]", ProposedMode: 0o644}); !ok || rem != 0 {
		t.Fatalf("expected applied=true rem=0 on incomplete fs coverage, got ok=%v rem=%d", ok, rem)
	}
	if !filesystemCollectorIncomplete(nil) {
		t.Fatal("filesystemCollectorIncomplete(nil) must be true")
	}
	if countWriteEdges(domain.Graph{Edges: []domain.Edge{{Type: graph.EdgeCanWrite}}}) != 1 {
		t.Fatal("countWriteEdges mismatch")
	}
}

func TestPlanSecurityAndPolicyComprehensive(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()

	// ReadBoundedFile: missing, directory, oversized
	if _, err := ReadBoundedFile(filepath.Join(dir, "nope"), 1024); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := ReadBoundedFile(dir, 1024); err == nil {
		t.Fatal("expected error for directory")
	}
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBoundedFile(bigPath, 16); err == nil {
		t.Fatal("expected error for oversized file")
	}
	if err := StrictDecodeJSON([]byte("   "), &Plan{}); err == nil {
		t.Fatal("expected error for empty JSON")
	}
	if err := StrictDecodeJSON([]byte(`{"unknown_field":1}`), &Plan{}); err == nil {
		t.Fatal("expected error for unknown JSON member")
	}

	// Build a valid executable plan & test LoadPlanForVerify / LoadAndValidatePlan / ValidatePlan
	f := domain.File{
		Path: "/opt/app/svc.conf", Kind: "service_config", Mode: posixFileTypeReg | 0o666,
		UID: 1000, GID: 1000, Device: 11, Inode: 222, MountID: 33, FSType: 0xef53,
		MountNamespace: "mnt:[1]", ACL: domain.NotObserved,
	}
	before := makeObservedFileSnapshot("host-1", "boot-1", "scan-1", now.Add(-2*time.Minute), f, domain.ControlFail, domain.ControlFail)
	plan, _ := makeBoundPlanAndAction(before, f, 0o644, now.Add(-time.Minute))
	host := HostBinding{HostID: "host-1", BootID: "boot-1", MountNamespace: "mnt:[1]", UserNamespace: "user:[1]", PIDNamespace: "pid:[1]"}

	writePlan := func(name string, p Plan) string {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		pPath := filepath.Join(dir, name)
		if err := os.WriteFile(pPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return pPath
	}

	goodPath := writePlan("good.json", plan)
	if loaded, err := LoadPlanForVerify(goodPath); err != nil || loaded.PlanDigest != plan.PlanDigest {
		t.Fatalf("LoadPlanForVerify failed: %v", err)
	}
	opts := ApplyOptions{LocalHost: &host, DryRun: true, Now: func() time.Time { return now }}
	if loaded, err := LoadAndValidatePlan(goodPath, opts); err != nil || loaded.PlanDigest != plan.PlanDigest {
		t.Fatalf("LoadAndValidatePlan failed: %v", err)
	}
	// LoadPlanForVerify error paths
	if _, err := LoadPlanForVerify(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected missing file error")
	}
	badJSON := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badJSON, []byte(`{"bogus":1}`), 0o600)
	if _, err := LoadPlanForVerify(badJSON); err == nil {
		t.Fatal("expected strict JSON decode error")
	}
	badSchema := plan
	badSchema.Schema = "wrong/v0"
	if _, err := LoadPlanForVerify(writePlan("schema.json", badSchema)); err == nil {
		t.Fatal("expected schema error")
	}
	tampered := plan
	tampered.PlanDigest = "deadbeef"
	if _, err := LoadPlanForVerify(writePlan("tampered.json", tampered)); err == nil {
		t.Fatal("expected digest mismatch")
	}
	tooMany := plan
	tooMany.Actions = make([]Action, MaxPlanActions+1)
	tooMany.PlanDigest, _ = tooMany.ComputeDigest()
	if _, err := LoadPlanForVerify(writePlan("toomany.json", tooMany)); err == nil {
		t.Fatal("expected max actions error")
	}
	if _, err := LoadAndValidatePlan(filepath.Join(dir, "missing.json"), opts); err == nil {
		t.Fatal("expected LoadAndValidatePlan read error")
	}
	if _, err := LoadAndValidatePlan(badJSON, opts); err == nil {
		t.Fatal("expected LoadAndValidatePlan decode error")
	}
	if _, err := LoadAndValidatePlan(writePlan("bad_val.json", badSchema), opts); err == nil {
		t.Fatal("expected LoadAndValidatePlan validate error")
	}

	// ValidatePlan exhaustive negative matrix
	reSign := func(p Plan) Plan {
		p.PlanDigest, _ = p.ComputeDigest()
		return p
	}
	valCases := []struct {
		name   string
		mutate func(*Plan, *ApplyOptions)
	}{
		{"bad_schema", func(p *Plan, _ *ApplyOptions) { p.Schema = "bad" }},
		{"missing_host", func(p *Plan, _ *ApplyOptions) { p.HostID = "" }},
		{"offline_root", func(p *Plan, _ *ApplyOptions) { p.OfflineRoot = "/mnt" }},
		{"container_profile", func(p *Plan, _ *ApplyOptions) { p.Profile = "container" }},
		{"nil_local_host", func(_ *Plan, o *ApplyOptions) { o.LocalHost = nil }},
		{"cross_host", func(_ *Plan, o *ApplyOptions) { h := host; h.HostID = "other"; o.LocalHost = &h }},
		{"exec_missing_boot", func(p *Plan, _ *ApplyOptions) { p.BootID = "" }},
		{"exec_missing_mnt", func(p *Plan, _ *ApplyOptions) { p.MountNamespace = "" }},
		{"exec_missing_user", func(p *Plan, _ *ApplyOptions) { p.UserNamespace = "" }},
		{"exec_missing_pid", func(p *Plan, _ *ApplyOptions) { p.PIDNamespace = "" }},
		{"boot_mismatch", func(_ *Plan, o *ApplyOptions) { h := host; h.BootID = "other"; o.LocalHost = &h }},
		{"mnt_mismatch", func(_ *Plan, o *ApplyOptions) { h := host; h.MountNamespace = "mnt:[2]"; o.LocalHost = &h }},
		{"user_mismatch", func(_ *Plan, o *ApplyOptions) { h := host; h.UserNamespace = "user:[2]"; o.LocalHost = &h }},
		{"pid_mismatch", func(_ *Plan, o *ApplyOptions) { h := host; h.PIDNamespace = "pid:[2]"; o.LocalHost = &h }},
		{"missing_scan_id", func(p *Plan, _ *ApplyOptions) { p.SnapshotScanID = "" }},
		{"zero_created", func(p *Plan, _ *ApplyOptions) { p.CreatedAt = time.Time{} }},
		{"future_created", func(p *Plan, _ *ApplyOptions) { p.CreatedAt = now.Add(time.Hour) }},
		{"future_snap", func(p *Plan, _ *ApplyOptions) { p.SnapshotCompletedAt = now.Add(time.Hour) }},
		{"snap_after_created", func(p *Plan, _ *ApplyOptions) { p.SnapshotCompletedAt = p.CreatedAt.Add(10 * time.Minute) }},
		{"expires_before_created", func(p *Plan, _ *ApplyOptions) { p.ExpiresAt = p.CreatedAt }},
		{"lifetime_too_long", func(p *Plan, _ *ApplyOptions) { p.ExpiresAt = p.CreatedAt.Add(MaxPlanLifetime + time.Hour) }},
		{"expired", func(p *Plan, _ *ApplyOptions) {
			p.CreatedAt = now.Add(-2 * time.Hour)
			p.ExpiresAt = now.Add(-time.Minute)
		}},
		{"stale_snap", func(p *Plan, _ *ApplyOptions) { p.SnapshotCompletedAt = now.Add(-48 * time.Hour) }},
		{"non_dry_run_no_approval", func(_ *Plan, o *ApplyOptions) { o.DryRun = false; o.ApprovedDigest = "" }},
		{"non_dry_run_wrong_approval", func(_ *Plan, o *ApplyOptions) { o.DryRun = false; o.ApprovedDigest = "wrong" }},
		{"too_many_actions", func(p *Plan, _ *ApplyOptions) { p.Actions = make([]Action, MaxPlanActions+1) }},
		{"missing_act_id", func(p *Plan, _ *ApplyOptions) { p.Actions[0].ID = "" }},
		{"dup_act_id", func(p *Plan, _ *ApplyOptions) { p.Actions = append(p.Actions, p.Actions[0]) }},
		{"non_linux", func(p *Plan, _ *ApplyOptions) { p.Actions[0].Platform = "darwin" }},
		{"exec_and_rec_only", func(p *Plan, _ *ApplyOptions) { p.Actions[0].RecommendationOnly = true }},
		{"exec_high_risk", func(p *Plan, _ *ApplyOptions) { p.Actions[0].RiskTier = "high" }},
		{"exec_non_rev", func(p *Plan, _ *ApplyOptions) { p.Actions[0].Reversible = false }},
		{"chmod_file_wrong_type", func(p *Plan, _ *ApplyOptions) { p.Actions[0].ResourceType = "directory" }},
		{"chmod_dir_wrong_type", func(p *Plan, _ *ApplyOptions) {
			p.Actions[0].Operation = OpChmodDir
			p.Actions[0].ResourceType = "file"
		}},
		{"bad_op", func(p *Plan, _ *ApplyOptions) { p.Actions[0].Operation = "shell_exec" }},
		{"missing_inode", func(p *Plan, _ *ApplyOptions) { p.Actions[0].HasExpectedInode = false }},
		{"missing_uid", func(p *Plan, _ *ApplyOptions) { p.Actions[0].HasExpectedUID = false }},
		{"missing_mode", func(p *Plan, _ *ApplyOptions) { p.Actions[0].HasExpectedMode = false }},
		{"missing_fstype", func(p *Plan, _ *ApplyOptions) { p.Actions[0].HasExpectedFSType = false }},
		{"missing_mount_id", func(p *Plan, _ *ApplyOptions) { p.Actions[0].HasExpectedMountID = false }},
		{"wrong_target_ns", func(p *Plan, _ *ApplyOptions) { p.Actions[0].TargetNamespace = "mnt:[9]" }},
		{"bad_category", func(p *Plan, _ *ApplyOptions) { p.Actions[0].ResourceCategory = "other" }},
		{"missing_ctrl", func(p *Plan, _ *ApplyOptions) { p.Actions[0].ControlID = "" }},
		{"dup_target", func(p *Plan, _ *ApplyOptions) { a2 := p.Actions[0]; a2.ID = "REM-2"; p.Actions = append(p.Actions, a2) }},
		{"bad_dep", func(p *Plan, _ *ApplyOptions) { p.Actions[0].Dependencies = []string{"NOPE"} }},
		{"dep_cycle", func(p *Plan, _ *ApplyOptions) {
			a2 := Action{ID: "REM-2", Platform: "linux", Operation: OpRecommendationOnly, RecommendationOnly: true, Dependencies: []string{p.Actions[0].ID}}
			p.Actions[0].Dependencies = []string{"REM-2"}
			p.Actions = append(p.Actions, a2)
		}},
		{"bad_conflict", func(p *Plan, _ *ApplyOptions) { p.Actions[0].Conflicts = []string{"NOPE"} }},
		{"active_conflict", func(p *Plan, _ *ApplyOptions) {
			a2 := Action{ID: "REM-2", Platform: "linux", Operation: OpRecommendationOnly, RecommendationOnly: true}
			p.Actions = append(p.Actions, a2)
			p.Actions[0].Conflicts = []string{"REM-2"}
		}},
	}
	for _, tc := range valCases {
		pCopy := plan
		pCopy.Actions = append([]Action(nil), plan.Actions...)
		oCopy := opts
		tc.mutate(&pCopy, &oCopy)
		pCopy = reSign(pCopy)
		if err := ValidatePlan(pCopy, oCopy); err == nil {
			t.Fatalf("ValidatePlan case %s unexpectedly succeeded", tc.name)
		}
	}

	// ValidateTargetPathPolicy & ValidateModeTransition exhaustive matrix
	baseAct := plan.Actions[0]
	for _, tc := range []struct {
		name string
		pol  TrustedOperationPolicy
		act  Action
		ok   bool
	}{
		{"valid_opt", TrustedOperationPolicy{}, baseAct, true},
		{"valid_search_dir", TrustedOperationPolicy{}, Action{ID: "D1", TargetResource: "/usr/bin", ResourceCategory: "search_dir", Operation: OpChmodDir, ResourceType: "directory", ExpectedBeforeMode: 0o777, ProposedMode: 0o755}, true},
		{"relative_path", TrustedOperationPolicy{}, Action{ID: "A", TargetResource: "opt/x"}, false},
		{"root_path", TrustedOperationPolicy{}, Action{ID: "A", TargetResource: "/"}, false},
		{"denied_prefix", TrustedOperationPolicy{}, Action{ID: "A", TargetResource: "/etc/shadow", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o666, ProposedMode: 0o644}, false},
		{"search_dir_wrong_op", TrustedOperationPolicy{}, Action{ID: "A", TargetResource: "/usr/bin", ResourceCategory: "search_dir", Operation: OpChmodFile, ResourceType: "file"}, false},
		{"sensitive_wrong_op", TrustedOperationPolicy{}, Action{ID: "A", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodDir, ResourceType: "directory"}, false},
		{"bad_cat", TrustedOperationPolicy{}, Action{ID: "A", TargetResource: "/opt/x", ResourceCategory: "unknown"}, false},
		{"rel_allowed_root", TrustedOperationPolicy{AllowedRoot: "rel/root"}, baseAct, false},
		{"escape_allowed_root", TrustedOperationPolicy{AllowedRoot: "/srv"}, baseAct, false},
		{"outside_prod_search_dir", TrustedOperationPolicy{}, Action{ID: "D2", TargetResource: "/tmp/bin", ResourceCategory: "search_dir", Operation: OpChmodDir, ResourceType: "directory", ExpectedBeforeMode: 0o777, ProposedMode: 0o755}, false},
		{"outside_prod_file", TrustedOperationPolicy{}, Action{ID: "F2", TargetResource: "/var/log/app.log", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o666, ProposedMode: 0o644}, false},
		{"mode_zero", TrustedOperationPolicy{}, Action{ID: "M", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0, ProposedMode: 0o644}, false},
		{"suid_mode", TrustedOperationPolicy{}, Action{ID: "M", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o4666, ProposedMode: 0o4644}, false},
		{"sticky_altered", TrustedOperationPolicy{}, Action{ID: "M", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o1777, ProposedMode: 0o0755}, false},
		{"adds_bits", TrustedOperationPolicy{}, Action{ID: "M", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o644, ProposedMode: 0o664}, false},
		{"noop_mode", TrustedOperationPolicy{}, Action{ID: "M", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o644, ProposedMode: 0o644}, false},
		{"strips_read_bit", TrustedOperationPolicy{}, Action{ID: "M", TargetResource: "/opt/x", ResourceCategory: "sensitive_file", Operation: OpChmodFile, ResourceType: "file", ExpectedBeforeMode: 0o644, ProposedMode: 0o600}, false},
	} {
		err := ValidateTargetPathPolicy(tc.pol, tc.act)
		if (err == nil) != tc.ok {
			t.Fatalf("ValidateTargetPathPolicy(%s) err=%v want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestSnapshotManifestDigestAndRecoveryCheckpoint(t *testing.T) {
	now := time.Now().UTC()
	kp, err := evidence.GenerateKeyPair("snap-test", now)
	if err != nil {
		t.Fatal(err)
	}
	trust := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp.Record}}

	f1 := domain.File{
		Path: "/opt/b.conf", Kind: "service_config", Mode: posixFileTypeReg | 0o666,
		UID: 0, GID: 0, Device: 1, Inode: 2, MountID: 3, FSType: 0xef53,
		MountNamespace: "mnt:[1]", ACL: domain.NotObserved,
		ACLEntries: []domain.ACLEntry{
			{Tag: "user", ID: 1000, Perms: 6, Default: true},
			{Tag: "group", ID: 100, Perms: 4, Default: false},
			{Tag: "user", ID: 500, Perms: 4, Default: false},
			{Tag: "user", ID: 100, Perms: 4, Default: false},
		},
	}
	f2 := f1
	f2.Path = "/opt/a.conf"
	f2.Inode = 3
	snap := makeObservedFileSnapshot("host-1", "boot-1", "scan-1", now.Add(-time.Minute), f1, domain.ControlFail, domain.ControlFail)
	snap.Files = append(snap.Files, f2)
	snap.Coverage = append(snap.Coverage,
		domain.Coverage{Collector: "filesystem", Scope: "a", Complete: true},
		domain.Coverage{Collector: "kernel", Scope: "b", Complete: true},
	)
	snap.Observations = append(snap.Observations,
		domain.Observation{Subject: "host-1", Key: "fs.x", Value: "1", State: domain.Observed, Collector: "filesystem", At: now},
		domain.Observation{Subject: "host-1", Key: "fs.x", Value: "2", State: domain.Observed, Collector: "filesystem", At: now},
		domain.Observation{Subject: "host-1", Key: "unrelated.key", Value: "ignore", State: domain.Observed},
	)
	snap.ControlResults = append(snap.ControlResults, domain.ControlResult{
		ID: "LASA-AA-001", Status: domain.ControlPass,
		ResourceOutcomes: []domain.ResourceOutcome{
			{ResourceID: "r2", Status: domain.ControlPass},
			{ResourceID: "r1", Status: domain.ControlPass},
		},
	})

	// computeSnapshotEvidenceDigestVersion edge cases
	if _, err := computeSnapshotEvidenceDigestVersion(nil, SnapshotEvidenceDigestVersion); err == nil {
		t.Fatal("expected nil snapshot error")
	}
	if _, err := computeSnapshotEvidenceDigestVersion(snap, "bad-schema"); err == nil {
		t.Fatal("expected bad schema error")
	}
	if _, err := computeSnapshotEvidenceDigestVersion(snap, SnapshotEvidenceDigestVersionV1); err != nil {
		t.Fatalf("v1 digest failed: %v", err)
	}
	dupSnap := cloneSnapshot(snap)
	dupSnap.Files = append(dupSnap.Files, dupSnap.Files[0])
	if _, err := ComputeSnapshotEvidenceDigest(&dupSnap); err == nil {
		t.Fatal("expected duplicate file error")
	}

	// verifySnapshotEvidenceManifest full matrix
	if err := verifySnapshotEvidenceManifest(nil, "", trust); err == nil {
		t.Fatal("expected nil snap failure")
	}
	if err := verifySnapshotEvidenceManifest(snap, "", trust); err == nil {
		t.Fatal("expected missing manifest failure")
	}
	signSnapshotManifestForTest(t, snap, kp, now)
	dig := snap.EvidenceManifest.EvidenceDigest
	if err := verifySnapshotEvidenceManifest(snap, dig, trust); err != nil {
		t.Fatalf("valid manifest failed: %v", err)
	}
	if err := verifySnapshotEvidenceManifest(snap, "wrong-digest", trust); err == nil {
		t.Fatal("expected digest binding mismatch")
	}
	// Missing envelope
	sNoEnv := *snap
	emNoEnv := *snap.EvidenceManifest
	emNoEnv.EvidenceEnvelope = nil
	sNoEnv.EvidenceManifest = &emNoEnv
	if err := verifySnapshotEvidenceManifest(&sNoEnv, "", trust); err == nil {
		t.Fatal("expected missing envelope error")
	}
	// Bad envelope JSON
	emBadEnv := *snap.EvidenceManifest
	emBadEnv.EvidenceEnvelope = []byte(`{bad`)
	sNoEnv.EvidenceManifest = &emBadEnv
	if err := verifySnapshotEvidenceManifest(&sNoEnv, "", trust); err == nil {
		t.Fatal("expected bad envelope JSON error")
	}
	// Untrusted key
	otherKP, _ := evidence.GenerateKeyPair("other", now)
	if err := verifySnapshotEvidenceManifest(snap, dig, evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{otherKP.Record}}); err == nil {
		t.Fatal("expected untrusted manifest error")
	}
	// Unsupported EvidenceDigestSchema (re-signed so signature passes)
	reSignManifest := func(mutate func(*evidence.SnapshotEvidenceManifest)) *domain.Snapshot {
		cp := *snap
		m := evidence.SnapshotEvidenceManifest{
			Schema: evidence.SnapshotManifestSchemaV1, EvidenceDigest: dig,
			EvidenceDigestSchema: SnapshotEvidenceDigestVersion, ScanID: cp.ScanID,
			HostID: cp.Host.ID, BootID: cp.Host.BootID,
			PolicyFingerprint: cp.Assessment.PolicyFingerprint, PolicyFingerprintVers: cp.Assessment.PolicyFingerprintVersion,
			SignedAt: now,
		}
		mutate(&m)
		env, err := evidence.SignPayload(kp, evidence.PayloadSnapshotManifest, m, m.HostID, now, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		envRaw, _ := json.Marshal(env)
		cp.EvidenceManifest = &domain.EvidenceManifest{
			Schema: m.Schema, EvidenceDigest: m.EvidenceDigest, EvidenceDigestSchema: m.EvidenceDigestSchema,
			ScanID: m.ScanID, HostID: m.HostID, BootID: m.BootID,
			PolicyFingerprint: m.PolicyFingerprint, PolicyFingerprintVers: m.PolicyFingerprintVers,
			SignedAt: m.SignedAt, EvidenceEnvelope: envRaw,
		}
		return &cp
	}
	if err := verifySnapshotEvidenceManifest(reSignManifest(func(m *evidence.SnapshotEvidenceManifest) { m.EvidenceDigestSchema = "v0" }), "", trust); err == nil {
		t.Fatal("expected unsupported digest schema error")
	}
	if err := verifySnapshotEvidenceManifest(reSignManifest(func(m *evidence.SnapshotEvidenceManifest) { m.EvidenceDigest = "0000" }), "", trust); err == nil {
		t.Fatal("expected recomputed digest mismatch")
	}
	if err := verifySnapshotEvidenceManifest(reSignManifest(func(m *evidence.SnapshotEvidenceManifest) { m.ScanID = "other-scan" }), "", trust); err == nil {
		t.Fatal("expected scan_id mismatch")
	}
	if err := verifySnapshotEvidenceManifest(reSignManifest(func(m *evidence.SnapshotEvidenceManifest) { m.HostID = "other-host" }), "", trust); err == nil {
		t.Fatal("expected host_id mismatch")
	}
	if err := verifySnapshotEvidenceManifest(reSignManifest(func(m *evidence.SnapshotEvidenceManifest) { m.BootID = "other-boot" }), "", trust); err == nil {
		t.Fatal("expected boot_id mismatch")
	}
	if err := verifySnapshotEvidenceManifest(reSignManifest(func(m *evidence.SnapshotEvidenceManifest) { m.PolicyFingerprint = "other-fp" }), "", trust); err == nil {
		t.Fatal("expected policy_fingerprint mismatch")
	}

	// verifyLifecycleCheckpointFreshness + verifyRecoveryArtifactStrict remaining branches
	recDir := filepath.Join(t.TempDir(), "rec")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(recDir, 0o700)
	st, err := storage.OpenState(recDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	if err := verifyLifecycleCheckpointFreshness("", ExecutionJournal{}); err != nil {
		t.Fatalf("empty args should return nil: %v", err)
	}
	if err := verifyLifecycleCheckpointFreshness(filepath.Join(t.TempDir(), "nonexistent"), ExecutionJournal{JournalID: "j1"}); err == nil {
		t.Fatal("expected open error for nonexistent recoveryDir")
	}
	if err := verifyLifecycleCheckpointFreshness(recDir, ExecutionJournal{JournalID: "j-missing"}); err != nil {
		t.Fatalf("missing checkpoint file should return nil: %v", err)
	}
	_ = st.AtomicFile(CheckpointFileName("j-bad"), []byte(`{corrupt`))
	if err := verifyLifecycleCheckpointFreshness(recDir, ExecutionJournal{JournalID: "j-bad"}); err == nil {
		t.Fatal("expected decode error for corrupt checkpoint")
	}
	cpGood := LifecycleCheckpoint{
		Schema: LifecycleCheckpointSchema, JournalID: "j-ok",
		LatestSequence: 3, LatestEventDigest: "dig-3", LifecycleStatus: "rollback_verified",
	}
	cpRaw, _ := json.Marshal(cpGood)
	_ = st.AtomicFile(CheckpointFileName("j-ok"), cpRaw)
	if err := verifyLifecycleCheckpointFreshness(recDir, ExecutionJournal{JournalID: "j-ok", LifecycleHeadSequence: 3, LifecycleHeadDigest: "dig-3"}); err != nil {
		t.Fatalf("expected matching checkpoint ok: %v", err)
	}
	if err := verifyLifecycleCheckpointFreshness(recDir, ExecutionJournal{JournalID: "j-ok", LifecycleHeadSequence: 2, LifecycleHeadDigest: "dig-2"}); err == nil {
		t.Fatal("expected stale checkpoint failure")
	}

	// verifyRecoveryArtifactStrict additional field mismatches
	baseBundle := RollbackBundle{
		Schema: RollbackBundleSchemaV2, JournalID: "j1", PlanDigest: "pd1", SnapshotEvidenceDigest: "sd1",
		HostID: "h1", BootID: "b1", MountNamespace: "mnt:[1]", UserNamespace: "user:[1]", PIDNamespace: "pid:[1]",
		ActionID: "A1", ExecutionID: "e1", AttemptID: "e1", TargetPath: "/opt/a",
		Inode: 10, Device: 20, OriginalMode: 0o666, AppliedMode: 0o644, State: "active", CreatedAt: now,
	}
	basePlan := Plan{PlanDigest: "pd1", SnapshotEvidenceDigest: "sd1", HostID: "h1", BootID: "b1", MountNamespace: "mnt:[1]", UserNamespace: "user:[1]", PIDNamespace: "pid:[1]"}
	baseAct := Action{ID: "A1", TargetResource: "/opt/a", HasExpectedInode: true, ExpectedInode: 10, HasExpectedDevice: true, ExpectedDevice: 20, HasExpectedMode: true, ExpectedBeforeMode: 0o666, ProposedMode: 0o644}
	baseJ := ExecutionJournal{JournalID: "j1"}

	checkBundleFail := func(name string, mut func(*RollbackBundle, *ExecutionRecord)) {
		b := baseBundle
		rec := ExecutionRecord{ActionID: "A1", ExecutionID: "e1", State: "mutation_verified"}
		mut(&b, &rec)
		dig, _ := b.ComputeBundleDigest()
		b.BundleDigest = dig
		if rec.BundleDigest == "" {
			rec.BundleDigest = dig
		}
		fname := "rb-" + name + ".json"
		raw, _ := json.Marshal(b)
		_ = st.AtomicFile(fname, raw)
		if rec.RollbackBundle == "" {
			rec.RollbackBundle = fname
		}
		if err := verifyRecoveryArtifactStrict(recDir, basePlan, baseAct, rec, baseJ); err == nil {
			t.Fatalf("verifyRecoveryArtifactStrict(%s) unexpectedly passed", name)
		}
	}
	checkBundleFail("bad_schema", func(b *RollbackBundle, _ *ExecutionRecord) { b.Schema = "v1" })
	checkBundleFail("plan_digest", func(b *RollbackBundle, _ *ExecutionRecord) { b.PlanDigest = "other" })
	checkBundleFail("snap_digest", func(b *RollbackBundle, _ *ExecutionRecord) { b.SnapshotEvidenceDigest = "other" })
	checkBundleFail("journal_id", func(b *RollbackBundle, _ *ExecutionRecord) { b.JournalID = "other" })
	checkBundleFail("exec_id", func(b *RollbackBundle, _ *ExecutionRecord) { b.ExecutionID = "other" })
	checkBundleFail("action_id", func(b *RollbackBundle, _ *ExecutionRecord) { b.ActionID = "other" })
	checkBundleFail("target_path", func(b *RollbackBundle, _ *ExecutionRecord) { b.TargetPath = "/opt/other" })
	checkBundleFail("device", func(b *RollbackBundle, _ *ExecutionRecord) { b.Device = 999 })
	checkBundleFail("host_id", func(b *RollbackBundle, _ *ExecutionRecord) { b.HostID = "other" })
	checkBundleFail("boot_id", func(b *RollbackBundle, _ *ExecutionRecord) { b.BootID = "other" })
	checkBundleFail("mnt_ns", func(b *RollbackBundle, _ *ExecutionRecord) { b.MountNamespace = "mnt:[2]" })
	checkBundleFail("user_ns", func(b *RollbackBundle, _ *ExecutionRecord) { b.UserNamespace = "user:[2]" })
	checkBundleFail("pid_ns", func(b *RollbackBundle, _ *ExecutionRecord) { b.PIDNamespace = "pid:[2]" })
	checkBundleFail("orig_mode", func(b *RollbackBundle, _ *ExecutionRecord) { b.OriginalMode = 0o600 })
	checkBundleFail("finalized_stale", func(b *RollbackBundle, _ *ExecutionRecord) { b.State = "rolled_back" })
	checkBundleFail("applied_mode", func(b *RollbackBundle, _ *ExecutionRecord) { b.AppliedMode = 0o600 })
	if err := verifyRecoveryArtifactStrict(recDir, basePlan, baseAct, ExecutionRecord{BundleDigest: "abc", RollbackBundle: "."}, baseJ); err == nil {
		t.Fatal("expected invalid bundle basename failure")
	}
}

func TestLifecycleAuthCorrelateAndSuccessorComprehensive(t *testing.T) {
	now := time.Now().UTC()
	kp1, err := evidence.GenerateKeyPair("k1", now)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := evidence.GenerateKeyPair("k2", now)
	if err != nil {
		t.Fatal(err)
	}
	ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp1.Record, kp2.Record}}

	// ValidateLifecycleTransition edge cases
	if err := ValidateLifecycleTransition("pending", ""); err == nil {
		t.Fatal("expected empty target error")
	}
	if err := ValidateLifecycleTransition("bogus", "pending"); err == nil {
		t.Fatal("expected unknown from error")
	}
	if CheckpointFileName("") != "lifecycle-head-unknown.json" || CheckpointFileName("a/b") != "lifecycle-head-a_b.json" {
		t.Fatal("CheckpointFileName mismatch")
	}

	// DerivedAttemptState & ClassifyLifecycleFreshness
	jEmpty := ExecutionJournal{}
	if DerivedAttemptState(jEmpty, "") != "" || DerivedAttemptState(jEmpty, "att-1") != "" {
		t.Fatal("expected empty DerivedAttemptState")
	}
	if f, err := ClassifyLifecycleFreshness(jEmpty, nil, true); f != FreshnessUnavailable || err == nil {
		t.Fatalf("expected unavailable+err, got %q %v", f, err)
	}
	if f, err := ClassifyLifecycleFreshness(jEmpty, nil, false); f != FreshnessUnavailable || err != nil {
		t.Fatalf("expected unavailable+nil, got %q %v", f, err)
	}
	cp := &LifecycleCheckpoint{Schema: "bad", JournalID: "j1", LatestSequence: 2, LatestEventDigest: "d2"}
	if _, err := ClassifyLifecycleFreshness(jEmpty, cp, true); err == nil {
		t.Fatal("expected bad checkpoint schema error")
	}
	cp.Schema = LifecycleCheckpointSchema
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j2", LifecycleHeadSequence: 2, LifecycleHeadDigest: "d2"}, cp, true); f != FreshnessSuperseded || err == nil {
		t.Fatalf("expected journal_id mismatch superseded, got %q %v", f, err)
	}
	if _, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1"}, cp, true); err == nil {
		t.Fatal("expected missing head error")
	}
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1", LifecycleHeadSequence: 2, LifecycleHeadDigest: "d2"}, cp, true); f != FreshnessCurrentAuthoritative || err != nil {
		t.Fatalf("expected current authoritative, got %q %v", f, err)
	}
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1", LifecycleHeadSequence: 2, LifecycleHeadDigest: "d2"}, cp, false); f != FreshnessHistoricalArtifact || err != nil {
		t.Fatalf("expected historical artifact, got %q %v", f, err)
	}
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1", LifecycleHeadSequence: 1, LifecycleHeadDigest: "d1"}, cp, true); f != FreshnessStale || err == nil {
		t.Fatalf("expected stale+err, got %q %v", f, err)
	}
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1", LifecycleHeadSequence: 1, LifecycleHeadDigest: "d1"}, cp, false); f != FreshnessHistoricalArtifact || err != nil {
		t.Fatalf("expected historical for stale non-current, got %q %v", f, err)
	}
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1", LifecycleHeadSequence: 3, LifecycleHeadDigest: "d3"}, cp, true); f != FreshnessSuperseded || err == nil {
		t.Fatalf("expected superseded for seq ahead, got %q %v", f, err)
	}
	if f, err := ClassifyLifecycleFreshness(ExecutionJournal{JournalID: "j1", LifecycleHeadSequence: 2, LifecycleHeadDigest: "conflict"}, cp, true); f != FreshnessSuperseded || err == nil {
		t.Fatalf("expected superseded for digest conflict, got %q %v", f, err)
	}

	// appendSignedLifecycleEvent edge cases + build valid journal
	scope := HostBinding{HostID: "h1", BootID: "b1", MountNamespace: "mnt:[1]"}
	if err := appendSignedLifecycleEvent(nil, ExecutionRecord{}, kp1, now, scope); err == nil {
		t.Fatal("expected nil journal error")
	}
	if err := appendSignedLifecycleEvent(&ExecutionJournal{}, ExecutionRecord{}, kp1, now, scope); err == nil {
		t.Fatal("expected missing journal_id error")
	}
	if err := appendSignedLifecycleEvent(&ExecutionJournal{JournalID: "j1"}, ExecutionRecord{}, kp1, now, scope); err == nil {
		t.Fatal("expected missing exec/attempt error")
	}
	jValid := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", JournalID: "j1",
		PlanDigest: "pd1", SnapshotEvidenceDigest: "sd1", HostID: "h1", BootID: "b1", StartedAt: now, UpdatedAt: now,
	}
	rec := ExecutionRecord{
		ActionID: "A1", ExecutionID: "e1", AttemptID: "e1", Operation: OpChmodFile,
		TargetResource: "/opt/a", ResourceType: "file", BeforeMode: "0666", AfterMode: "0644",
		HasDevice: true, Device: 1, HasInode: true, Inode: 2, BundleDigest: "bd1", RollbackBundle: "/rec/rb.json",
		Timestamp: now,
	}
	for i, st := range []string{"pending", "preconditions_verified", "recovery_persisted", "mutation_intent", "mutation_attempted", "mutation_verified"} {
		rec.State = st
		if err := appendSignedLifecycleEvent(&jValid, rec, kp1, now.Add(time.Duration(i)*time.Second), scope); err != nil {
			t.Fatal(err)
		}
	}
	// Idempotent same-state append returns nil without duplicating
	if err := appendSignedLifecycleEvent(&jValid, rec, kp1, now.Add(10*time.Second), scope); err != nil {
		t.Fatal(err)
	}
	if DerivedAttemptState(jValid, "e1") != "mutation_verified" {
		t.Fatalf("unexpected DerivedAttemptState: %q", DerivedAttemptState(jValid, "e1"))
	}
	jValid.Records = []ExecutionRecord{rec}

	// ValidateLifecycleHistory failure matrix
	if err := ValidateLifecycleHistory(ExecutionJournal{}, LifecycleValidationOptions{RequireAuthenticated: true}); err == nil {
		t.Fatal("expected error for auth empty events")
	}
	if err := ValidateLifecycleHistory(ExecutionJournal{}, LifecycleValidationOptions{}); err != nil {
		t.Fatalf("legacy empty events should pass: %v", err)
	}
	cloneJ := func() ExecutionJournal {
		c := jValid
		c.Events = append([]ExecutionLifecycleEvent(nil), jValid.Events...)
		c.Records = append([]ExecutionRecord(nil), jValid.Records...)
		return c
	}
	histCases := []struct {
		name string
		opts LifecycleValidationOptions
		mut  func(*ExecutionJournal)
	}{
		{"auth_no_jid", LifecycleValidationOptions{RequireAuthenticated: true}, func(j *ExecutionJournal) { j.JournalID = "" }},
		{"auth_no_head", LifecycleValidationOptions{RequireAuthenticated: true}, func(j *ExecutionJournal) { j.LifecycleHeadSequence = 0 }},
		{"no_jid", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.JournalID = "" }},
		{"no_plan_dig", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.PlanDigest = "" }},
		{"no_snap_dig", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.SnapshotEvidenceDigest = "" }},
		{"no_host", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.HostID = "" }},
		{"ev_bad_schema", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].Schema = "bad" }},
		{"ev_bad_jid", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].JournalID = "other" }},
		{"ev_no_exec", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].ExecutionID = "" }},
		{"ev_no_act", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].ActionID = "" }},
		{"ev_bad_plan", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].PlanDigest = "x" }},
		{"ev_bad_snap", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].SnapshotDigest = "x" }},
		{"ev_bad_host", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].HostID = "x" }},
		{"ev_seq_0", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].Sequence = 0 }},
		{"ev0_seq_2", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].Sequence = 2 }},
		{"ev0_has_prev", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].PreviousEventDigest = "x" }},
		{"ev_seq_gap", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[1].Sequence = 9 }},
		{"ev_back_time", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[1].RecordedAt = j.Events[0].RecordedAt.Add(-time.Second) }},
		{"ev_zero_time", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[0].RecordedAt = time.Time{} }},
		{"ev_multi_act", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[1].ActionID = "A2" }},
		{"ev_multi_exec", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Events[1].ExecutionID = "e2" }},
		{"ev_auth_nil_env", LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}, func(j *ExecutionJournal) { j.Events[0].EvidenceEnvelope = nil }},
		{"ev_auth_seq_mis", LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}, func(j *ExecutionJournal) {
			e := *j.Events[0].EvidenceEnvelope
			e.Sequence = 99
			j.Events[0].EvidenceEnvelope = &e
		}},
		{"ev_auth_prev_mis", LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}, func(j *ExecutionJournal) {
			e := *j.Events[1].EvidenceEnvelope
			e.PreviousDigest = "bad"
			j.Events[1].EvidenceEnvelope = &e
		}},
		{"head_seq_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.LifecycleHeadSequence = 99 }},
		{"head_dig_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.LifecycleHeadDigest = "bad" }},
		{"outer_signer_mis", LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts, ExpectedOuterKeyID: kp2.Record.KeyID}, func(j *ExecutionJournal) {}},
		{"rec_no_id", LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}, func(j *ExecutionJournal) { j.Records[0].AttemptID = ""; j.Records[0].ExecutionID = "" }},
		{"rec_no_events", LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}, func(j *ExecutionJournal) { j.Records[0].AttemptID = "missing" }},
		{"rec_state_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].State = "pending" }},
		{"rec_act_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].ActionID = "A2" }},
		{"rec_exec_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].ExecutionID = "e2" }},
		{"rec_op_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].Operation = OpChmodDir }},
		{"rec_target_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].TargetResource = "/opt/z" }},
		{"rec_bmode_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].BeforeMode = "0600" }},
		{"rec_amode_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].AfterMode = "0600" }},
		{"rec_dev_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].Device = 99 }},
		{"rec_ino_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].Inode = 99 }},
		{"rec_bdig_mis", LifecycleValidationOptions{}, func(j *ExecutionJournal) { j.Records[0].BundleDigest = "other" }},
	}
	for _, tc := range histCases {
		jc := cloneJ()
		tc.mut(&jc)
		if err := ValidateLifecycleHistory(jc, tc.opts); err == nil {
			t.Fatalf("ValidateLifecycleHistory(%s) unexpectedly succeeded", tc.name)
		}
	}

	// AuthenticateLifecycleEvents negative cases
	if err := AuthenticateLifecycleEvents([]ExecutionLifecycleEvent{{}}, ts); err == nil {
		t.Fatal("expected nil envelope error")
	}
	evTamper := jValid.Events[0]
	evTamper.HostID = "other"
	if err := AuthenticateLifecycleEvents([]ExecutionLifecycleEvent{evTamper}, ts); err == nil {
		t.Fatal("expected host_id mismatch error")
	}
	evBodyTamper := jValid.Events[0]
	evBodyTamper.Detail = "mutated"
	if err := AuthenticateLifecycleEvents([]ExecutionLifecycleEvent{evBodyTamper}, ts); err == nil {
		t.Fatal("expected signed payload mismatch error")
	}

	// AuthenticateJournal negative cases
	if _, _, err := AuthenticateJournal(jValid, ts); err == nil {
		t.Fatal("expected unsigned journal error")
	}
	envGood, err := signJournalEnvelope(kp1, jValid, jValid.HostID, now, jValid.LifecycleHeadSequence, jValid.LifecycleHeadDigest)
	if err != nil {
		t.Fatal(err)
	}
	jSigned := cloneJ()
	jSigned.EvidenceEnvelope = &envGood
	if _, vr, err := AuthenticateJournal(jSigned, ts); err != nil || !vr.Trusted {
		t.Fatalf("expected valid journal auth, got err=%v vr=%+v", err, vr)
	}
	// Missing payload_type
	jNoPT := cloneJ()
	eNoPT := envGood
	eNoPT.PayloadType = ""
	jNoPT.EvidenceEnvelope = &eNoPT
	if _, _, err := AuthenticateJournal(jNoPT, ts); err == nil {
		t.Fatal("expected missing payload_type error")
	}
	// Outer body mutated
	jMut := cloneJ()
	jMut.EvidenceEnvelope = &envGood
	jMut.PartialError = "tampered"
	if _, _, err := AuthenticateJournal(jMut, ts); err == nil {
		t.Fatal("expected outer body mismatch error")
	}
	// Bad schema / host / seq / prev_digest inside signed journal
	signArbitrary := func(payload any, hostID string, seq uint64, prev string) ExecutionJournal {
		e, err := evidence.SignPayload(kp1, evidence.PayloadJournal, payload, hostID, now, seq, prev)
		if err != nil {
			t.Fatal(err)
		}
		out := cloneJ()
		out.EvidenceEnvelope = &e
		return out
	}
	jBadSch := cloneJ()
	jBadSch.Schema = "bad"
	if _, _, err := AuthenticateJournal(signArbitrary(jBadSch, "h1", jBadSch.LifecycleHeadSequence, jBadSch.LifecycleHeadDigest), ts); err == nil {
		t.Fatal("expected bad schema error")
	}
	jBadHost := cloneJ()
	if _, _, err := AuthenticateJournal(signArbitrary(jBadHost, "wrong-host", jBadHost.LifecycleHeadSequence, jBadHost.LifecycleHeadDigest), ts); err == nil {
		t.Fatal("expected host_id mismatch error")
	}
	if _, _, err := AuthenticateJournal(signArbitrary(jValid, "h1", 999, jValid.LifecycleHeadDigest), ts); err == nil {
		t.Fatal("expected sequence mismatch error")
	}
	if _, _, err := AuthenticateJournal(signArbitrary(jValid, "h1", jValid.LifecycleHeadSequence, "wrong-prev"), ts); err == nil {
		t.Fatal("expected prev_digest mismatch error")
	}

	// mergeTrustSources: trust store + revoked key + signingKeyDir bootstrap + empty error
	if _, err := mergeTrustSources("", "", ""); err == nil {
		t.Fatal("expected empty trust store error")
	}
	keyDir := t.TempDir()
	_ = os.Chmod(keyDir, 0o700)
	bootKP, err := evidence.InitSigningIdentity(keyDir, "boot", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if bootTS, err := mergeTrustSources("", "", keyDir); err != nil || len(bootTS.Keys) != 1 {
		t.Fatalf("signingKeyDir bootstrap failed: %v", err)
	}
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	if err := evidence.TrustPublicKey(trustDir, bootKP.Record); err != nil {
		t.Fatal(err)
	}
	if err := evidence.RevokeTrustedKey(trustDir, bootKP.Record.KeyID, now); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "pub.json")
	pubRaw, _ := json.Marshal(bootKP.Record)
	_ = os.WriteFile(pubPath, pubRaw, 0o600)
	if _, err := mergeTrustSources(trustDir, pubPath, ""); err == nil {
		t.Fatal("expected revoked key rejection when re-passed via trustedKeyPath")
	}

	// ValidateSuccessorAuthorization: valid + negative matrix
	if err := ValidateSuccessorAuthorization("", kp1.Record.KeyID, kp2.Record.KeyID, jValid, scope, ts); err == nil {
		t.Fatal("expected empty path error")
	}
	if err := ValidateSuccessorAuthorization(filepath.Join(t.TempDir(), "nope"), kp1.Record.KeyID, kp2.Record.KeyID, jValid, scope, ts); err == nil {
		t.Fatal("expected missing file error")
	}
	writeAuth := func(name string, a SuccessorAuthorization, signer *evidence.KeyPair, mutateAfter func(*SuccessorAuthorization)) string {
		if signer != nil {
			env, err := evidence.SignPayload(signer, evidence.PayloadSuccessorAuth, a, a.HostID, now, 0, "")
			if err != nil {
				t.Fatal(err)
			}
			a.EvidenceEnvelope = &env
		}
		if mutateAfter != nil {
			mutateAfter(&a)
		}
		raw, _ := json.Marshal(a)
		p := filepath.Join(t.TempDir(), name+".json")
		_ = os.WriteFile(p, raw, 0o600)
		return p
	}
	validAuth := SuccessorAuthorization{
		Schema: SuccessorAuthSchemaV1, OriginalKeyID: kp1.Record.KeyID, SuccessorKeyID: kp2.Record.KeyID,
		JournalID: "j1", ExecutionID: "e1", AttemptID: "e1",
		HostID: "h1", BootID: "b1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	if err := ValidateSuccessorAuthorization(writeAuth("ok", validAuth, kp1, nil), kp1.Record.KeyID, kp2.Record.KeyID, jValid, scope, ts); err != nil {
		t.Fatalf("expected valid successor auth to pass: %v", err)
	}
	for _, tc := range []struct {
		name   string
		signer *evidence.KeyPair
		mut    func(*SuccessorAuthorization)
		after  func(*SuccessorAuthorization)
	}{
		{"bad_schema", kp1, func(a *SuccessorAuthorization) { a.Schema = "v0" }, nil},
		{"orig_mismatch", kp1, func(a *SuccessorAuthorization) { a.OriginalKeyID = "other" }, nil},
		{"succ_mismatch", kp1, func(a *SuccessorAuthorization) { a.SuccessorKeyID = "other" }, nil},
		{"host_mismatch", kp1, func(a *SuccessorAuthorization) { a.HostID = "other" }, nil},
		{"exec_mismatch", kp1, func(a *SuccessorAuthorization) { a.ExecutionID = "nope" }, nil},
		{"att_mismatch", kp1, func(a *SuccessorAuthorization) { a.AttemptID = "nope" }, nil},
		{"future_issued", kp1, func(a *SuccessorAuthorization) { a.IssuedAt = now.Add(time.Hour) }, nil},
		{"no_env", nil, func(*SuccessorAuthorization) {}, nil},
		{"wrong_signer", kp2, func(*SuccessorAuthorization) {}, nil},
		{"outer_tamper", kp1, func(*SuccessorAuthorization) {}, func(a *SuccessorAuthorization) { a.ExpiresAt = a.ExpiresAt.Add(time.Minute) }},
	} {
		a := validAuth
		tc.mut(&a)
		p := writeAuth(tc.name, a, tc.signer, tc.after)
		if err := ValidateSuccessorAuthorization(p, kp1.Record.KeyID, kp2.Record.KeyID, jValid, scope, ts); err == nil {
			t.Fatalf("ValidateSuccessorAuthorization(%s) unexpectedly succeeded", tc.name)
		}
	}
}

func TestResourceIdentityJournalCorrelateVerifyAndDecisions(t *testing.T) {
	now := time.Now().UTC()
	fBefore := domain.File{
		Path: "/opt/svc/app.conf", Kind: "service_config", Mode: posixFileTypeReg | 0o666,
		UID: 1000, GID: 1000, Device: 10, Inode: 200, MountID: 30, FSType: 0xef53,
		MountNamespace: "mnt:[1]", ACL: domain.NotObserved,
	}
	fAfter := fBefore
	fAfter.Mode = posixFileTypeReg | 0o644

	before := makeObservedFileSnapshot("host-1", "boot-1", "scan-1", now.Add(-10*time.Minute), fBefore, domain.ControlFail, domain.ControlFail)
	after := makeObservedFileSnapshot("host-1", "boot-1", "scan-2", now.Add(-1*time.Minute), fAfter, domain.ControlPass, domain.ControlPass)
	plan, act := makeBoundPlanAndAction(before, fBefore, 0o644, now.Add(-8*time.Minute))

	// ResolveTargetResource negative & edge cases
	if r := ResolveTargetResource(nil, act, true); r.Status != ResourceEvidenceIncomplete {
		t.Fatalf("expected incomplete for nil snap, got %+v", r)
	}
	if r := ResolveTargetResource(before, Action{TargetResource: "rel"}, false); r.Status != ResourceScopeIncompatible {
		t.Fatalf("expected scope incompatible, got %+v", r)
	}
	if r := ResolveTargetResource(before, Action{TargetResource: "/opt/a", ResourceType: "sysctl"}, false); r.Status != ResourceIdentityUnsupported {
		t.Fatalf("expected unsupported type, got %+v", r)
	}
	aNoDev := act
	aNoDev.HasExpectedDevice = false
	if r := ResolveTargetResource(before, aNoDev, true); r.Status != ResourceEvidenceIncomplete {
		t.Fatalf("expected missing dev/ino incomplete, got %+v", r)
	}
	aNoMnt := act
	aNoMnt.HasExpectedMountID = false
	if r := ResolveTargetResource(before, aNoMnt, true); r.Status != ResourceEvidenceIncomplete {
		t.Fatalf("expected missing mount_id incomplete, got %+v", r)
	}
	aNoNS := act
	aNoNS.TargetNamespace = ""
	if r := ResolveTargetResource(before, aNoNS, true); r.Status != ResourceEvidenceIncomplete {
		t.Fatalf("expected missing target_ns incomplete, got %+v", r)
	}
	// Contradictory duplicate records at same path
	sContra := cloneSnapshot(before)
	fAlt := sContra.Files[0]
	fAlt.Inode = 999
	sContra.Files = append(sContra.Files, fAlt)
	if r := ResolveTargetResource(&sContra, act, true); r.Status != ResourceMetadataContradictory {
		t.Fatalf("expected contradictory, got %+v", r)
	}
	// Ambiguous duplicate matching records
	sAmb := cloneSnapshot(before)
	sAmb.Files = append(sAmb.Files, sAmb.Files[0])
	if r := ResolveTargetResource(&sAmb, act, true); r.Status != ResourceAmbiguous {
		t.Fatalf("expected ambiguous, got %+v", r)
	}
	// requireObservedFilesystemFact & requireACLCapabilityObservations negative cases
	if _, err := requireObservedFilesystemFact(nil, nil, "file.metadata"); err == nil {
		t.Fatal("expected nil error")
	}
	sObs := cloneSnapshot(before)
	sObs.Observations = append(sObs.Observations, sObs.Observations[0]) // duplicate
	if _, err := requireObservedFilesystemFact(&sObs, &sObs.Files[0], "file.metadata"); err == nil {
		t.Fatal("expected duplicate obs error")
	}
	sObs.Observations[len(sObs.Observations)-1].Value = "different"
	if _, err := requireObservedFilesystemFact(&sObs, &sObs.Files[0], "file.metadata"); err == nil {
		t.Fatal("expected conflicting obs error")
	}
	for _, col := range []string{"", "counterfactual-sim", "other"} {
		sCol := cloneSnapshot(before)
		sCol.Observations[0].Collector = col
		if _, err := requireObservedFilesystemFact(&sCol, &sCol.Files[0], "file.metadata"); err == nil {
			t.Fatalf("expected collector %q error", col)
		}
	}
	sUnknownObs := cloneSnapshot(before)
	sUnknownObs.Observations[0].State = domain.Unknown
	if _, err := requireObservedFilesystemFact(&sUnknownObs, &sUnknownObs.Files[0], "file.metadata"); err == nil {
		t.Fatal("expected non-observed state error")
	}
	sACLDis := cloneSnapshot(before)
	sACLDis.Observations[1].Value = "true"
	if err := requireACLCapabilityObservations(&sACLDis, &sACLDis.Files[0]); err == nil {
		t.Fatal("expected ACL disagreement error")
	}
	sCapDis := cloneSnapshot(before)
	sCapDis.Observations[2].Value = "true"
	if err := requireACLCapabilityObservations(&sCapDis, &sCapDis.Files[0]); err == nil {
		t.Fatal("expected cap disagreement error")
	}

	// validateBeforeState & detectUnintendedChanges & formatResourceState & bitsOnlyRemovedWrite & observationAfterExecution
	if formatResourceState(nil) != "" {
		t.Fatal("expected empty formatResourceState(nil)")
	}
	if bitsOnlyRemovedWrite(0o644, 0o664) || bitsOnlyRemovedWrite(0o644, 0o644) || bitsOnlyRemovedWrite(0o644, 0o600) || !bitsOnlyRemovedWrite(0o666, 0o644) {
		t.Fatal("bitsOnlyRemovedWrite failed")
	}
	if err := observationAfterExecution(ResourceResolution{}, time.Time{}); err == nil {
		t.Fatal("expected zero execAt error")
	}
	if err := observationAfterExecution(ResourceResolution{}, now); err == nil {
		t.Fatal("expected missing observedAt error")
	}
	if err := observationAfterExecution(ResourceResolution{Identity: LinuxFileIdentity{HasObservedAt: true, ObservedAt: now.Add(-time.Second)}}, now); err == nil {
		t.Fatal("expected observedAt <= execAt error")
	}
	if validateBeforeState(act, nil) == "" {
		t.Fatal("expected nil before file error")
	}
	for _, mut := range []func(*domain.File){
		func(f *domain.File) { f.Device = 99 },
		func(f *domain.File) { f.Inode = 99 },
		func(f *domain.File) { f.MountID = 99 },
		func(f *domain.File) { f.MountNamespace = "mnt:[2]" },
		func(f *domain.File) { f.FSType = 0x1234 },
		func(f *domain.File) { f.Kind = "directory" },
		func(f *domain.File) { f.UID = 999 },
		func(f *domain.File) { f.GID = 999 },
		func(f *domain.File) { f.Mode = posixFileTypeReg | 0o600 },
		func(f *domain.File) { f.Mode = posixFileTypeLnk | 0o666 },
		func(f *domain.File) { f.ACL = domain.Unknown },
		func(f *domain.File) { f.ACL = domain.Observed },
		func(f *domain.File) { f.ACL = domain.NotApplicable },
		func(f *domain.File) { f.Capabilities = "cap_net_raw+ep" },
	} {
		fc := fBefore
		mut(&fc)
		if msg := validateBeforeState(act, &fc); msg == "" {
			t.Fatalf("expected validateBeforeState rejection for %+v", fc)
		}
	}
	fDiff := fAfter
	fDiff.Device = 99
	fDiff.MountID = 88
	fDiff.FSType = 0x77
	fDiff.MountNamespace = "mnt:[2]"
	fDiff.Kind = "directory"
	fDiff.UID = 2
	fDiff.GID = 2
	fDiff.ACL = domain.Observed
	fDiff.Capabilities = "cap_sys_admin+ep"
	fDiff.Mode = posixFileTypeDir | 0o4777
	if changes := detectUnintendedChanges(act, &fBefore, &fDiff); len(changes) < 10 {
		t.Fatalf("expected >=10 unintended changes, got %d: %v", len(changes), changes)
	}

	// VerifyPlannedResourceState: Partial, ImprovedDifferent, Unchanged, Regressed, Non-FS, Missing
	if sc := VerifyPlannedResourceState(before, after, Action{ResourceType: "sysctl"}); sc.PostconditionStatus != PostconditionIncomparable {
		t.Fatalf("expected incomparable for non-fs, got %+v", sc)
	}
	makeAfterMode := func(mode uint32) *domain.Snapshot {
		fa := fBefore
		fa.Mode = posixFileTypeReg | mode
		return makeObservedFileSnapshot("host-1", "boot-1", "scan-2", now.Add(-time.Minute), fa, domain.ControlPass, domain.ControlPass)
	}
	if sc := VerifyPlannedResourceState(before, makeAfterMode(0o664), act); sc.PostconditionStatus != PostconditionPartial {
		t.Fatalf("expected partial, got %+v", sc)
	}
	if sc := VerifyPlannedResourceState(before, makeAfterMode(0o600), act); sc.PostconditionStatus != PostconditionImprovedDifferent {
		t.Fatalf("expected improved_different, got %+v", sc)
	}
	if sc := VerifyPlannedResourceState(before, makeAfterMode(0o666), act); sc.PostconditionStatus != PostconditionUnchanged {
		t.Fatalf("expected unchanged, got %+v", sc)
	}
	if sc := VerifyPlannedResourceState(before, makeAfterMode(0o777), act); sc.PostconditionStatus != PostconditionIncomparable {
		t.Fatalf("expected incomparable on added bits unintended change, got %+v", sc)
	}

	// VerifyPlan + VerifyPlanWithOptions comprehensive scenarios
	resVP, err := VerifyPlan(before, after, plan, act.ID)
	if err != nil || len(resVP) != 1 || resVP[0].Status != VerifyExactPostcondition {
		t.Fatalf("VerifyPlan failed: res=%+v err=%v", resVP, err)
	}

	// validateVerifyOptions errors
	for _, vo := range []VerifyOptions{
		{AttemptID: "a1"},
		{RequireAuthenticated: true},
		{RequireAuthenticated: true, JournalPath: "/tmp/j"},
		{MinAssurance: "bogus"},
	} {
		if err := validateVerifyOptions(vo); err == nil {
			t.Fatalf("expected validateVerifyOptions error for %+v", vo)
		}
	}

	// Empty plan actions with and without strict options
	emptyPlan := plan
	emptyPlan.Actions = nil
	if res, err := VerifyPlanWithOptions(before, after, emptyPlan, VerifyOptions{}); err != nil || len(res) != 0 {
		t.Fatalf("expected empty ok, got %+v %v", res, err)
	}
	if _, err := VerifyPlanWithOptions(before, after, emptyPlan, VerifyOptions{MinAssurance: "exact_postcondition"}); err == nil {
		t.Fatal("expected error for empty plan with MinAssurance")
	}
	if _, err := VerifyPlanWithOptions(before, after, plan, VerifyOptions{ActionFilter: "NO-SUCH-ACT"}); err == nil {
		t.Fatal("expected error for unmatched ActionFilter")
	}

	// Post-reboot & legacy policy & signed before/after snapshot manifests
	afterReboot := makeObservedFileSnapshot("host-1", "boot-2", "scan-2", now.Add(-time.Minute), fAfter, domain.ControlPass, domain.ControlPass)
	resRB, err := VerifyPlanWithOptions(before, afterReboot, plan, VerifyOptions{Now: func() time.Time { return now }})
	if err != nil || len(resRB) != 1 || resRB[0].VerificationMode != ModePostRebootReassessment {
		t.Fatalf("expected post-reboot reassessment, got %+v err=%v", resRB, err)
	}
	kpSnap, _ := evidence.GenerateKeyPair("snap", now)
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	_ = evidence.TrustPublicKey(trustDir, kpSnap.Record)
	bSigned := makeObservedFileSnapshot("host-1", "boot-1", "scan-1", now.Add(-10*time.Minute), fBefore, domain.ControlFail, domain.ControlFail)
	aSigned := makeObservedFileSnapshot("host-1", "boot-1", "scan-2", now.Add(-1*time.Minute), fAfter, domain.ControlPass, domain.ControlPass)
	pSigned, _ := makeBoundPlanAndAction(bSigned, fBefore, 0o644, now.Add(-8*time.Minute))
	signSnapshotManifestForTest(t, bSigned, kpSnap, now)
	signSnapshotManifestForTest(t, aSigned, kpSnap, now)
	resBothSigned, err := VerifyPlanWithOptions(bSigned, aSigned, pSigned, VerifyOptions{TrustStoreDir: trustDir, Now: func() time.Time { return now }})
	if err != nil || len(resBothSigned) != 1 || resBothSigned[0].Decision.SnapshotSignatureTrusted != DimVerified {
		t.Fatalf("expected both snapshot manifests verified, got %+v err=%v", resBothSigned, err)
	}

	// Verify() direct branches (host/profile/scope/time/resource outcomes/aggregate controls)
	if r := Verify(nil, after, act); r.Status != VerifyUnknownLostVisibility {
		t.Fatalf("expected unknown for nil before, got %+v", r)
	}
	diffHost := cloneSnapshot(after)
	diffHost.Host.ID = "other"
	if r := Verify(before, &diffHost, act); r.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable for diff host, got %+v", r)
	}
	diffProf := cloneSnapshot(after)
	diffProf.Profile = "fast"
	if r := Verify(before, &diffProf, act); r.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable for diff profile, got %+v", r)
	}
	diffScope := cloneSnapshot(after)
	diffScope.Host.Scope = "other"
	if r := Verify(before, &diffScope, act); r.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable for diff scope, got %+v", r)
	}
	revTime := cloneSnapshot(after)
	revTime.Completed = before.Completed.Add(-time.Minute)
	if r := Verify(before, &revTime, act); r.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable for reversed time, got %+v", r)
	}
	// Aggregate control transitions (no TargetResourceID)
	aggAct := Action{ID: "AGG", ControlID: "C-AGG", Domain: "ssh"}
	makeAggSnap := func(id string, at time.Time, st domain.ControlStatus, extra []domain.ControlResult) *domain.Snapshot {
		ctrls := append([]domain.ControlResult{{ID: "C-AGG", Status: st}}, extra...)
		return &domain.Snapshot{ScanID: id, Profile: "deep", Completed: at, Host: domain.Host{ID: "h1", Scope: "Live"}, ControlResults: ctrls}
	}
	bPass := makeAggSnap("b", now.Add(-2*time.Minute), domain.ControlPass, []domain.ControlResult{{ID: "C2", Status: domain.ControlPass}})
	aPass := makeAggSnap("a", now.Add(-time.Minute), domain.ControlPass, []domain.ControlResult{{ID: "C2", Status: domain.ControlUnknown}})
	aFail := makeAggSnap("a", now.Add(-time.Minute), domain.ControlFail, []domain.ControlResult{{ID: "C2", Status: domain.ControlFail}})
	bFail := makeAggSnap("b", now.Add(-2*time.Minute), domain.ControlFail, []domain.ControlResult{{ID: "C2", Status: domain.ControlPass}})
	aPassNewFail := makeAggSnap("a", now.Add(-time.Minute), domain.ControlPass, []domain.ControlResult{{ID: "C2", Status: domain.ControlFail}})
	if Verify(bPass, aPass, aggAct).Status != VerifyAlreadyPassing {
		t.Fatal("expected VerifyAlreadyPassing")
	}
	if Verify(bPass, aFail, aggAct).Status != VerifyRegressed {
		t.Fatal("expected VerifyRegressed")
	}
	if Verify(bFail, aPassNewFail, aggAct).Status != VerifyNewIssueIntroduced {
		t.Fatal("expected VerifyNewIssueIntroduced")
	}
	if Verify(bFail, aPass, aggAct).Status != VerifyFixed {
		t.Fatal("expected VerifyFixed")
	}
	if Verify(bFail, aFail, aggAct).Status != VerifyStillFailing {
		t.Fatal("expected VerifyStillFailing")
	}
	if Verify(bFail, aPass, Action{ID: "NOCTRL"}).Status != VerifyUnknownLostVisibility {
		t.Fatal("expected unknown for empty ControlID")
	}

	// validatePlanVerifyScope comprehensive rejection coverage
	scopeMutCases := []func(*domain.Snapshot, *domain.Snapshot, *Plan, *Action){
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.SnapshotScanID = "" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.ScanID = "other" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.ScanID = "" },
		func(b *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.ScanID = b.ScanID },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.CreatedAt = time.Time{} },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.SnapshotCompletedAt = time.Time{} },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Completed = time.Time{} },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Completed = time.Time{} },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Completed = now.Add(time.Hour) },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) {
			b.Completed = b.Completed.Add(-time.Second)
		},
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) {
			p.CreatedAt = p.SnapshotCompletedAt.Add(-time.Hour)
		},
		func(b *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Completed = b.Completed },
		func(_ *domain.Snapshot, a *domain.Snapshot, p *Plan, _ *Action) { a.Completed = p.CreatedAt },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.HostID = "" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.ID = "other" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.OS = "darwin" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.Platform = "darwin" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.Platform = "darwin" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) {
			a.Platform = &domain.PlatformInfo{Environment: "container", DistroID: "ubuntu"}
		},
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) {
			a.Platform = &domain.PlatformInfo{Environment: "vm", DistroID: "debian"}
		},
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.Profile = "" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Profile = "fast" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.Scope = "" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Host.Scope = "other" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.CollectionScope = "other" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.OfflineRoot = "/mnt/root" },
		func(b *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) {
			b.Host.Scope = "Offline rootfs scan (/mnt)"
			a.Host.Scope = b.Host.Scope
		},
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.BootID = "" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.BootID = "other" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.MountNamespace = "" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.UserNamespace = "" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.PIDNamespace = "" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.MountNamespace = "mnt:[9]" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.UserNamespace = "user:[9]" },
		func(b *domain.Snapshot, _ *domain.Snapshot, _ *Plan, _ *Action) { b.Host.PIDNamespace = "pid:[9]" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Host.MountNamespace = "mnt:[9]" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Host.UserNamespace = "user:[9]" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Host.PIDNamespace = "pid:[9]" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, p *Plan, _ *Action) { p.Baseline = "" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) {
			a.Assessment = &domain.BaselineAssessment{Baseline: "workstation"}
		},
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) {
			a.Assessment = &domain.BaselineAssessment{Baseline: "server", PolicyFingerprint: "different"}
		},
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) {
			a.Assessment = &domain.BaselineAssessment{Baseline: "server", PolicyFingerprint: plan.PolicyFingerprint, PolicyFingerprintVersion: "v2"}
		},
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.TargetResourceID = "" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.TargetResource = "rel" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.TargetNamespace = "mnt:[9]" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.ResourceType = "other" },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.HasExpectedDevice = false },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.HasExpectedMountID = false },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.HasExpectedMode = false },
		func(_ *domain.Snapshot, _ *domain.Snapshot, _ *Plan, ac *Action) { ac.TargetResourceID = "wrong-hash" },
		func(_ *domain.Snapshot, a *domain.Snapshot, _ *Plan, _ *Action) { a.Coverage = nil },
	}
	for i, mut := range scopeMutCases {
		bc := *before
		bc.Host = before.Host
		bc.Coverage = append([]domain.Coverage(nil), before.Coverage...)
		ac := *after
		ac.Host = after.Host
		ac.Coverage = append([]domain.Coverage(nil), after.Coverage...)
		pc := plan
		actc := act
		mut(&bc, &ac, &pc, &actc)
		if st, _, _, _, _ := validatePlanVerifyScope(&bc, &ac, pc, actc, now); st == "" {
			t.Fatalf("scopeMutCases[%d] unexpectedly returned empty status", i)
		}
	}

	// loadExecutionJournalReadOnly & correlateExecutionJournalStrict negative matrix
	jFile := filepath.Join(t.TempDir(), "j.json")
	_ = os.WriteFile(jFile, []byte(`{"schema":"bad"}`), 0o600)
	if _, err := loadExecutionJournalReadOnly(jFile); err == nil {
		t.Fatal("expected bad journal schema error")
	}
	_ = os.WriteFile(jFile, []byte(`{"schema":"lasa.remediation-journal/v1","dry_run":true}`), 0o600)
	if _, err := loadExecutionJournalReadOnly(jFile); err == nil {
		t.Fatal("expected dry_run journal error")
	}
	scOK := VerifyPlannedResourceState(before, after, act)
	baseJ := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest,
		SnapshotEvidenceDigest: plan.SnapshotEvidenceDigest, HostID: plan.HostID, BootID: plan.BootID,
		Records: []ExecutionRecord{{
			ActionID: act.ID, ExecutionID: "e1", AttemptID: "e1",
			Operation: OpChmodFile, TargetResource: act.TargetResource,
			State: "mutation_verified", BeforeMode: "0666", AfterMode: "0644",
			HasDevice: true, Device: act.ExpectedDevice, HasInode: true, Inode: act.ExpectedInode,
			HasMountID: true, MountID: act.ExpectedMountID, HasUID: true, UID: act.ExpectedUID,
			HasGID: true, GID: act.ExpectedGID, HasFSMagic: true, FSMagic: act.ExpectedFSType,
			Timestamp: now.Add(-5 * time.Minute), MutationAttemptedAt: now.Add(-5 * time.Minute), MutationVerifiedAt: now.Add(-4 * time.Minute),
		}},
	}
	if _, err := correlateExecutionJournalStrict(baseJ, plan, act, before, after, scOK, "e1"); err != nil {
		t.Fatalf("expected valid journal correlation: %v", err)
	}
	corrCases := []func(*ExecutionJournal, *Plan, *Action){
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.PlanDigest = "other" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.HostID = "other" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.BootID = "other" },
		func(_ *ExecutionJournal, p *Plan, _ *Action) { p.SnapshotEvidenceDigest = "" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.SnapshotEvidenceDigest = "" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.SnapshotEvidenceDigest = "other" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records = nil },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].State = "rollback_verified" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].State = "mutation_failed" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) {
			r2 := j.Records[0]
			r2.AttemptID = "e2"
			j.Records = append(j.Records, r2)
		},
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].DryRun = true },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].Operation = "" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].Operation = OpChmodDir },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].TargetResource = "/opt/other" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].BeforeMode = "" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].BeforeMode = "0600" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].AfterMode = "" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].AfterMode = "0600" },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].HasDevice = false },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].Inode = 999 },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].HasMountID = false },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].MountID = 999 },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].HasUID = false },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].UID = 999 },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].GID = 999 },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].HasFSMagic = false },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].FSMagic = 123 },
		func(j *ExecutionJournal, _ *Plan, _ *Action) {
			j.Records[0].AttemptID = ""
			j.Records[0].ExecutionID = ""
		},
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].MutationVerifiedAt = time.Time{} },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].Timestamp = time.Time{} },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].Timestamp = plan.CreatedAt.Add(-time.Hour) },
		func(j *ExecutionJournal, _ *Plan, _ *Action) { j.Records[0].Timestamp = plan.ExpiresAt.Add(time.Hour) },
		func(j *ExecutionJournal, _ *Plan, _ *Action) {
			j.Records[0].MutationVerifiedAt = j.Records[0].MutationAttemptedAt.Add(-time.Second)
		},
		func(j *ExecutionJournal, _ *Plan, _ *Action) {
			j.Records[0].MutationVerifiedAt = after.Completed.Add(time.Second)
		},
		func(j *ExecutionJournal, _ *Plan, _ *Action) {
			j.Records[0].RollbackBundle = "rb.json"
			j.Records[0].BundleDigest = ""
		},
	}
	for i, mut := range corrCases {
		jc := baseJ
		jc.Records = append([]ExecutionRecord(nil), baseJ.Records...)
		pc := plan
		actc := act
		mut(&jc, &pc, &actc)
		if _, err := correlateExecutionJournalStrict(jc, pc, actc, before, after, scOK, ""); err == nil {
			t.Fatalf("corrCases[%d] unexpectedly succeeded", i)
		}
	}

	// verification_decision.go: enforceMinAssuranceStrict & finalizeVerification matrix
	if !hasDisqualifyingLimitation([]string{"legacy_report_limitation: x"}) || hasDisqualifyingLimitation([]string{"other"}) {
		t.Fatal("hasDisqualifyingLimitation mismatch")
	}
	if prependDetail("", "d") != "d" || prependDetail("p", "") != "p" || prependDetail("p", "d") != "p; d" {
		t.Fatal("prependDetail mismatch")
	}
	if got := appendUnique([]string{"a"}, ""); len(got) != 1 {
		t.Fatal("appendUnique empty failed")
	}
	if got := appendUnique([]string{"a"}, "a"); len(got) != 1 {
		t.Fatal("appendUnique dup failed")
	}
	for _, tc := range []struct {
		res VerificationResult
		req VerificationRequirements
	}{
		{VerificationResult{VerificationMode: ModeLegacyLimitedAssurance}, VerificationRequirements{MinAssurance: "planned_operation"}},
		{VerificationResult{VerificationMode: ModePostRebootReassessment}, VerificationRequirements{MinAssurance: "planned_operation"}},
		{VerificationResult{Status: VerifyStillFailing}, VerificationRequirements{MinAssurance: "planned_operation"}},
		{VerificationResult{Decision: VerificationDecision{ExactPostconditionVerified: DimFailed}}, VerificationRequirements{MinAssurance: "exact_postcondition"}},
		{VerificationResult{Status: VerifyRegressed, ExactPostconditionMatch: true, Decision: VerificationDecision{ExactPostconditionVerified: DimVerified}}, VerificationRequirements{MinAssurance: "exact_postcondition"}},
		{VerificationResult{Decision: VerificationDecision{ExecutionCorrelated: DimFailed}}, VerificationRequirements{MinAssurance: "journal_correlated"}},
		{VerificationResult{Status: VerifyRegressed, Decision: VerificationDecision{ExecutionCorrelated: DimVerified, ExactPostconditionVerified: DimVerified}}, VerificationRequirements{MinAssurance: "journal_correlated"}},
		{VerificationResult{Decision: VerificationDecision{SignatureTrusted: DimFailed}}, VerificationRequirements{MinAssurance: "authenticated"}},
		{VerificationResult{Decision: VerificationDecision{SignatureTrusted: DimVerified, LifecycleVerified: DimFailed}}, VerificationRequirements{MinAssurance: "authenticated"}},
		{VerificationResult{Decision: VerificationDecision{SignatureTrusted: DimVerified, LifecycleVerified: DimVerified, RecoveryBindingVerified: DimFailed}}, VerificationRequirements{MinAssurance: "authenticated"}},
		{VerificationResult{Decision: VerificationDecision{SignatureTrusted: DimVerified, LifecycleVerified: DimVerified, RecoveryBindingVerified: DimVerified, ChronologyVerified: DimFailed}}, VerificationRequirements{MinAssurance: "authenticated"}},
		{VerificationResult{Decision: VerificationDecision{SignatureTrusted: DimVerified, LifecycleVerified: DimVerified, RecoveryBindingVerified: DimVerified, ChronologyVerified: DimVerified, ExecutionCorrelated: DimFailed}}, VerificationRequirements{MinAssurance: "authenticated"}},
		{VerificationResult{Status: VerifyExactPostcondition, Decision: VerificationDecision{SignatureTrusted: DimVerified, LifecycleVerified: DimVerified, RecoveryBindingVerified: DimVerified, ChronologyVerified: DimVerified, ExecutionCorrelated: DimVerified}}, VerificationRequirements{MinAssurance: "authenticated"}},
		{VerificationResult{}, VerificationRequirements{MinAssurance: "unknown_level"}},
	} {
		if err := enforceMinAssuranceStrict(tc.res, tc.req); err == nil {
			t.Fatalf("expected enforceMinAssuranceStrict failure for %+v / %+v", tc.res, tc.req)
		}
	}
	finAuthFail := finalizeVerification(VerificationResult{
		Status: VerifyStillFailing,
		Decision: VerificationDecision{
			ScopeComparable: DimVerified, SignatureTrusted: DimVerified,
		},
	}, VerificationRequirements{RequireAuthenticated: true})
	if finAuthFail.Status != VerifyStillFailing || !strings.Contains(finAuthFail.Detail, "authenticated evidence of unsuccessful") {
		t.Fatalf("unexpected finalizeVerification(authOK+priorFailure): %+v", finAuthFail)
	}
	finNoAuth := finalizeVerification(VerificationResult{}, VerificationRequirements{RequireAuthenticated: true})
	if finNoAuth.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable when auth missing, got %+v", finNoAuth)
	}
	finMissingDim := finalizeVerification(VerificationResult{
		Decision: VerificationDecision{ScopeComparable: DimVerified, SignatureTrusted: DimVerified, LifecycleVerified: DimFailed},
	}, VerificationRequirements{RequireAuthenticated: true})
	if finMissingDim.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable when required dim missing, got %+v", finMissingDim)
	}
}
