//go:build linux

package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestBaselinesPolicyValidationAndVerdicts(t *testing.T) {
	// ParseAssuranceLevel all levels + unknown
	cases := map[string]domain.AssuranceLevel{
		"declared_config":  domain.AssuranceDeclaredConfig,
		"1":                domain.AssuranceDeclaredConfig,
		"runtime_observed": domain.AssuranceRuntimeObserved,
		"2":                domain.AssuranceRuntimeObserved,
		"cross_validated":  domain.AssuranceCrossValidated,
		"3":                domain.AssuranceCrossValidated,
		"kernel_enforced":  domain.AssuranceKernelEnforced,
		"4":                domain.AssuranceKernelEnforced,
		"trusted_attested": domain.AssuranceTrustedAttested,
		"5":                domain.AssuranceTrustedAttested,
		"unknown":          domain.AssuranceNone,
	}
	for in, want := range cases {
		if got := ParseAssuranceLevel(in); got != want {
			t.Fatalf("ParseAssuranceLevel(%q) = %v, want %v", in, got, want)
		}
	}

	var nilPolicy *PolicyFile
	if got := nilPolicy.RequiredAssuranceLevel("LASA-KRN-001"); got != domain.AssuranceNone {
		t.Fatalf("nil policy RequiredAssuranceLevel = %v", got)
	}

	// ParseExpiry RFC3339, YYYY-MM-DD, empty, invalid
	if _, ok, err := ParseExpiry(""); err != nil || ok {
		t.Fatalf("empty expiry = (%v,%v)", ok, err)
	}
	if ts, ok, err := ParseExpiry("2030-01-02T03:04:05Z"); err != nil || !ok || ts.Year() != 2030 {
		t.Fatalf("RFC3339 expiry = (%v,%v,%v)", ts, ok, err)
	}
	if ts, ok, err := ParseExpiry("2030-01-02"); err != nil || !ok || ts.Hour() != 23 {
		t.Fatalf("date expiry = (%v,%v,%v)", ts, ok, err)
	}
	if _, _, err := ParseExpiry("not-a-date"); err == nil {
		t.Fatalf("invalid expiry should error")
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if exclusionActive(ExcludedEntry{ID: "LASA-KRN-001", Expires: "not-a-date"}, now) {
		t.Fatal("malformed expiry must fail closed")
	}
	if exclusionActive(ExcludedEntry{ID: "LASA-KRN-001", Expires: "2025-01-01"}, now) {
		t.Fatal("expired exclusion must not be active")
	}
	if !exclusionActive(ExcludedEntry{ID: "LASA-KRN-001", Expires: "2027-01-01"}, now) {
		t.Fatal("future exclusion should be active")
	}
	if !exclusionActive(ExcludedEntry{ID: "LASA-KRN-001"}, now) {
		t.Fatal("exclusion without expiry should be active")
	}

	// LoadPolicyFile error branches
	dir := t.TempDir()
	if _, err := LoadPolicyFile(filepath.Join(dir, "nonexistent.yaml")); err == nil {
		t.Fatalf("missing file should fail")
	}
	if _, err := LoadPolicyFile(dir); err == nil {
		t.Fatalf("directory should fail non-regular check")
	}
	oversize := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(oversize, make([]byte, (512<<10)+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(oversize); err == nil {
		t.Fatalf("oversized policy file should fail")
	}

	badYAMLs := []struct {
		name string
		body string
	}{
		{"syntax", "apiVersion: [unclosed"},
		{"apiversion", "apiVersion: lasa.baseline/v99\nname: bad\n"},
		{"min_assurance", "apiVersion: lasa.baseline/v1\nmin_assurance: bogus\n"},
		{"empty_ctrl_key", "apiVersion: lasa.baseline/v1\ncontrol_assurance:\n  '': runtime_observed\n"},
		{"bad_ctrl_lvl", "apiVersion: lasa.baseline/v1\ncontrol_assurance:\n  LASA-KRN-001: bogus\n"},
		{"bad_overlay", "apiVersion: lasa.baseline/v1\noverlays: [nonexistent]\n"},
		{"excl_missing_reason", "apiVersion: lasa.baseline/v1\nexclude:\n  - id: LASA-KRN-001\n"},
		{"excl_conflict", "apiVersion: lasa.baseline/v1\nrequire: [LASA-KRN-001]\nexclude:\n  - id: LASA-KRN-001\n    reason: conflict\n"},
		{"excl_bad_expiry", "apiVersion: lasa.baseline/v1\nexclude:\n  - id: LASA-KRN-001\n    reason: ok\n    expires: bad-date\n"},
	}
	for _, tc := range badYAMLs {
		p := filepath.Join(dir, tc.name+".yaml")
		if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicyFile(p); err == nil {
			t.Fatalf("LoadPolicyFile(%s) expected error", tc.name)
		}
	}

	// ResolveBaseline with nil platform
	if name, auto := ResolveBaseline("auto", nil); name != "general" || !auto {
		t.Fatalf("ResolveBaseline(auto, nil) = (%q,%v)", name, auto)
	}

	// ComputeAssessment: mandatory NotAssessed + all mandatory Pass
	incon := ComputeAssessment("general", false, []domain.ControlResult{
		{ID: "C1", Domain: "kernel", Mandatory: true, Status: domain.ControlNotAssessed},
	})
	if incon.Verdict != domain.VerdictInconclusive || incon.MandatoryUnknown != 1 {
		t.Fatalf("mandatory NotAssessed verdict = %+v", incon)
	}
	pass := ComputeAssessment("general", false, []domain.ControlResult{
		{ID: "C1", Domain: "kernel", Mandatory: true, Status: domain.ControlPass},
	})
	if pass.Verdict != domain.VerdictPass {
		t.Fatalf("all mandatory pass verdict = %+v", pass)
	}
}

func TestEvaluateHelpersMetricsAndPolicyFingerprint(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	// ComputePolicyFingerprint edge cases: nil specs, zero evalTime, duplicate/blank overlays, min_assurance.
	pf := &PolicyFile{
		APIVersion:   "lasa.baseline/v1",
		Name:         "org-strict",
		Overlays:     []string{" ", "hardened", "HARDENED"},
		MinAssurance: "runtime_observed",
	}
	fp := ComputePolicyFingerprint("general", "org-strict", pf, nil, time.Time{})
	if len(fp) != 64 {
		t.Fatalf("expected 64-char sha256 fingerprint, got %q", fp)
	}

	// deriveControlAssurance with unresolved evidence ID -> AssuranceNone
	if got := deriveControlAssurance(domain.ControlResult{Status: domain.ControlPass, Evidence: []string{"missing"}}, map[string]domain.Observation{}); got != domain.AssuranceNone {
		t.Fatalf("unresolved evidence assurance = %v, want None", got)
	}

	// deriveControlReasonCode all branches
	reasonTests := []struct {
		res  domain.ControlResult
		want domain.ReasonCode
	}{
		{domain.ControlResult{Status: domain.ControlNotApplicable}, domain.ReasonNotApplicable},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "stale advisory DB"}, domain.ReasonStaleEvidence},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "budget limit exceeded"}, domain.ReasonBudgetExhausted},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "unassessed namespace"}, domain.ReasonUnassessedNamespace},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "conflicting observations"}, domain.ReasonConflictingEvidence},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "incomplete collector"}, domain.ReasonIncomplete},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "unsupported kernel"}, domain.ReasonUnsupportedKernel},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "permission denied"}, domain.ReasonPermissionDenied},
		{domain.ControlResult{Status: domain.ControlUnknown, Reason: "absent"}, domain.ReasonMissingEvidence},
	}
	for _, tc := range reasonTests {
		if got := deriveControlReasonCode(tc.res); got != tc.want {
			t.Fatalf("deriveControlReasonCode(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}

	if severityScore("low") != 30 || severityScore("info") != 20 {
		t.Fatalf("unexpected severity scores")
	}

	// computeAssuranceMetrics privilege scopes + unassessed namespaces
	obs := map[string]domain.Observation{
		"firewall.listeners_unassessed_ns_count": domain.Fact("h", "firewall.listeners_unassessed_ns_count", "3", "fw", "fw", domain.Observed, now),
	}
	mRoot := computeAssuranceMetrics(&domain.Snapshot{Platform: &domain.PlatformInfo{IsHostRoot: true}}, nil, obs)
	if mRoot.PrivilegeScope != "host_root" || mRoot.UnassessedNamespaces != 3 {
		t.Fatalf("mRoot = %+v", mRoot)
	}
	mUserNS := computeAssuranceMetrics(&domain.Snapshot{Platform: &domain.PlatformInfo{UserNamespaceRoot: true}}, nil, nil)
	if mUserNS.PrivilegeScope != "userns_root" {
		t.Fatalf("mUserNS = %+v", mUserNS)
	}

	// Evaluate with 3 conflicting observations on same key + Unknown->Observed overwrite + resource mismatch invariant.
	hostID := domain.Hash("host", "conflict")
	snap := &domain.Snapshot{
		Completed: now,
		Host:      domain.Host{ID: hostID, OS: "linux"},
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact(hostID, "kernel.randomize_va_space", "2", "s1", "k", domain.Observed, now),
			domain.Fact(hostID, "kernel.randomize_va_space", "0", "s2", "k", domain.Observed, now),
			domain.Fact(hostID, "kernel.randomize_va_space", "2", "s3", "k", domain.Observed, now),
			domain.Fact(hostID, "kernel.dmesg_restrict", "", "s1", "k", domain.Unknown, now),
			domain.Fact(hostID, "kernel.dmesg_restrict", "1", "s2", "k", domain.Observed, now),
		},
	}
	results, _, _ := Evaluate(snap, Options{Baseline: "general"})
	for _, r := range results {
		if r.ID == "LASA-KRN-001" && r.Status != domain.ControlUnknown {
			t.Fatalf("conflicting kernel.randomize_va_space must be Unknown, got %s", r.Status)
		}
		if r.ID == "LASA-KRN-003" && r.Status != domain.ControlPass {
			t.Fatalf("dmesg_restrict Unknown->Observed should pass, got %s", r.Status)
		}
	}
}

func TestResourceOutcomesAndFileMetadataValidation(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	f := domain.File{ID: "f1", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, Inode: 100, Device: 1, ACL: domain.NotObserved}

	// ValidateFileMetadataObservation branches
	badMeta := []string{
		"",
		"badtoken",
		"mode=0755 mode=0755",
		"mode=notnum uid=0 gid=0 inode=100 device=1",
		"mode=0777 uid=0 gid=0 inode=100 device=1",
		"mode=0755 uid=1000 gid=0 inode=100 device=1",
		"mode=0755 uid=0 gid=1000 inode=100 device=1",
		"mode=0755 uid=0 gid=0 inode=999 device=1",
		"mode=0755 uid=0 gid=0 inode=100 device=9",
		"mode=0755 uid=0 gid=0 inode=100 device=1 extra=1",
		"mode=0755 uid=0",
	}
	for _, v := range badMeta {
		valid, legacy, _ := ValidateFileMetadataObservation(domain.Observation{Value: v}, f)
		if valid || legacy {
			t.Fatalf("ValidateFileMetadataObservation(%q) = (%v,%v), want (false,false)", v, valid, legacy)
		}
	}
	if valid, legacy, _ := ValidateFileMetadataObservation(domain.Observation{Value: "mode=0755 uid=0 gid=0"}, f); valid || !legacy {
		t.Fatalf("legacy metadata expected (false,true), got (%v,%v)", valid, legacy)
	}
	if valid, legacy, _ := ValidateFileMetadataObservation(domain.Observation{Value: "mode=0755 uid=0 gid=0 inode=100 device=1"}, f); !valid || legacy {
		t.Fatalf("valid metadata expected (true,false), got (%v,%v)", valid, legacy)
	}

	if !filesystemCollectorIncomplete(nil) {
		t.Fatalf("nil snapshot must be incomplete")
	}
	if !filesystemCollectorIncomplete(&domain.Snapshot{Coverage: []domain.Coverage{{Collector: "filesystem", Complete: false}}}) {
		t.Fatalf("incomplete filesystem coverage must return true")
	}
	var cr domain.ControlResult
	appendUniqueLimitation(nil, "msg")
	appendUniqueLimitation(&cr, "dup")
	appendUniqueLimitation(&cr, "dup")
	if len(cr.Limitations) != 1 {
		t.Fatalf("appendUniqueLimitation failed deduplication: %v", cr.Limitations)
	}

	// evaluateACLRestriction branches: default skipped, non-root group permissive, other permissive, valid non-permissive Observed ACL.
	if perm, unsup, _ := evaluateACLRestriction(domain.File{
		ACL: domain.Observed,
		ACLEntries: []domain.ACLEntry{
			{Tag: "user", ID: 1000, Perms: 0o7, Default: true},
			{Tag: "group", ID: 1000, Perms: 0o6},
			{Tag: "mask", Perms: 0o6},
		},
	}, 0o2); !perm || unsup {
		t.Fatalf("permissive group ACL = (%v,%v)", perm, unsup)
	}
	if perm, unsup, _ := evaluateACLRestriction(domain.File{
		ACL:        domain.Observed,
		ACLEntries: []domain.ACLEntry{{Tag: "other", Perms: 0o6}},
	}, 0o2); !perm || unsup {
		t.Fatalf("permissive other ACL = (%v,%v)", perm, unsup)
	}
	if perm, unsup, _ := evaluateACLRestriction(domain.File{
		ACL: domain.Observed,
		ACLEntries: []domain.ACLEntry{
			{Tag: "user_obj", Perms: 0o7},
			{Tag: "user", ID: 1000, Perms: 0o4},
			{Tag: "group_obj", Perms: 0o5},
			{Tag: "mask", Perms: 0o5},
			{Tag: "other", Perms: 0o5},
		},
	}, 0o2); perm || unsup {
		t.Fatalf("safe observed ACL should pass, got (%v,%v)", perm, unsup)
	}

	// aclObservationConflicts branches: conflict, unknown state, false mismatch, invalid string
	idx := buildSubjectObsIndex(&domain.Snapshot{
		Observations: []domain.Observation{
			domain.Fact("f-conf", "file.acl_present", "true", "fs", "fs", domain.Observed, now),
			domain.Fact("f-conf", "file.acl_present", "false", "fs", "fs", domain.Observed, now),
			domain.Fact("f-unk", "file.acl_present", "", "fs", "fs", domain.Unknown, now),
			domain.Fact("f-false", "file.acl_present", "false", "fs", "fs", domain.Observed, now),
			domain.Fact("f-bad", "file.acl_present", "maybe", "fs", "fs", domain.Observed, now),
		},
	})
	if !aclObservationConflicts(idx, domain.File{ID: "f-conf", ACL: domain.NotObserved}) {
		t.Fatalf("conflicting file.acl_present should return true")
	}
	if !aclObservationConflicts(idx, domain.File{ID: "f-unk", ACL: domain.NotObserved}) {
		t.Fatalf("unknown file.acl_present should return true")
	}
	if !aclObservationConflicts(idx, domain.File{ID: "f-false", ACL: domain.Observed}) {
		t.Fatalf("false vs Observed should conflict")
	}
	if !aclObservationConflicts(idx, domain.File{ID: "f-bad", ACL: domain.NotObserved}) {
		t.Fatalf("invalid file.acl_present value should conflict")
	}

	// evaluateResourceOutcomes for LASA-FS-004 (metaConflict), LASA-FS-005 (invalidFileIdentity), LASA-FS-006 (all branches + PASS), and early return on NotApplicable.
	resNA := domain.ControlResult{Status: domain.ControlNotApplicable}
	evaluateResourceOutcomes(ControlSpec{ID: "LASA-FS-004"}, &resNA, &domain.Snapshot{})

	hostID := domain.Hash("host", "ro")
	snap := &domain.Snapshot{
		Host:     domain.Host{ID: hostID},
		Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
		Files: []domain.File{
			{ID: "dir-conf", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, Inode: 1, Device: 1, ACL: domain.NotObserved},
			{ID: "", Path: "/usr/bin/ping", Capabilities: "cap_net_raw=ep"},
			{ID: "sock-acl-fail", Path: "/var/run/docker.sock", Kind: "runtime_socket", Mode: 0o660, UID: 0, GID: 999, Inode: 10, Device: 1, ACL: domain.Observed, ACLEntries: []domain.ACLEntry{{Tag: "user", ID: 1000, Perms: 0o6}, {Tag: "mask", Perms: 0o6}}},
			{ID: "sock-nometa", Path: "/run/containerd/containerd.sock", Kind: "runtime_socket", Mode: 0o660, UID: 0, GID: 0, Inode: 11, Device: 1, ACL: domain.NotObserved},
			{ID: "sock-acl-conf", Path: "/run/crio/crio.sock", Kind: "runtime_socket", Mode: 0o660, UID: 0, GID: 0, Inode: 12, Device: 1, ACL: domain.NotObserved},
			{ID: "sock-pass", Path: "/run/good/docker.sock", Kind: "runtime_socket", Mode: 0o660, UID: 0, GID: 0, Inode: 13, Device: 1, ACL: domain.NotObserved},
		},
		Observations: []domain.Observation{
			domain.Fact("dir-conf", "file.metadata", "mode=0755 uid=0 gid=0 inode=1 device=1", "fs", "fs", domain.Observed, now),
			domain.Fact("dir-conf", "file.metadata", "mode=0750 uid=0 gid=0 inode=1 device=1", "fs", "fs", domain.Observed, now),
			domain.Fact("sock-acl-conf", "file.metadata", "mode=0660 uid=0 gid=0 inode=12 device=1", "fs", "fs", domain.Observed, now),
			domain.Fact("sock-acl-conf", "file.acl_present", "true", "fs", "fs", domain.Observed, now),
			domain.Fact("sock-pass", "file.metadata", "mode=0660 uid=0 gid=0 inode=13 device=1", "fs", "fs", domain.Observed, now),
		},
	}
	resFS4 := domain.ControlResult{Status: domain.ControlPass}
	evaluateResourceOutcomes(ControlSpec{ID: "LASA-FS-004"}, &resFS4, snap)
	if resFS4.Status != domain.ControlUnknown {
		t.Fatalf("FS-004 metaConflict = %s, want unknown", resFS4.Status)
	}
	resFS5 := domain.ControlResult{Status: domain.ControlPass}
	evaluateResourceOutcomes(ControlSpec{ID: "LASA-FS-005"}, &resFS5, snap)
	if resFS5.Status != domain.ControlUnknown {
		t.Fatalf("FS-005 invalid identity = %s, want unknown", resFS5.Status)
	}
	resFS6 := domain.ControlResult{Status: domain.ControlPass}
	evaluateResourceOutcomes(ControlSpec{ID: "LASA-FS-006"}, &resFS6, snap)
	if resFS6.Status != domain.ControlFail || len(resFS6.ResourceOutcomes) != 4 {
		t.Fatalf("FS-006 status=%s outcomes=%d", resFS6.Status, len(resFS6.ResourceOutcomes))
	}
}

func TestContainerEvalSecurityBranches(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	if len(buildSubjectObsIndex(nil)) != 0 {
		t.Fatalf("nil snapshot obs index should be empty")
	}
	idx := buildSubjectObsIndex(&domain.Snapshot{
		Observations: []domain.Observation{
			{Subject: "", Key: "ignored"},
			domain.Fact("p1", "k", "v", "s", "c", domain.Unknown, now),
		},
	})
	if _, ok, _ := idx.lookupObserved("p1", "k"); ok {
		t.Fatalf("unknown obs must not return observed=true")
	}
	if ok, _ := processCollectorComplete(nil); ok {
		t.Fatalf("nil snapshot process collector must be incomplete")
	}
	if ok, _ := processCollectorComplete(&domain.Snapshot{Coverage: []domain.Coverage{{Collector: "process", Complete: false}}}); ok {
		t.Fatalf("incomplete process collector must return false")
	}
	if _, ok := procCapEffective(domain.Process{Capabilities: map[string]uint64{"CapBnd": 1}}); ok {
		t.Fatalf("missing CapEff/eff should return false")
	}
	if got := procUserNSPrivilegeScope(domain.Process{
		Identity:   domain.Credentials{UIDMap: "0 0 4294967295\n"},
		Namespaces: map[string]string{"user": "user:[4026531837]"},
	}); got != "initial_userns" {
		t.Fatalf("initial_userns scope = %q", got)
	}
	if got := procUserNSPrivilegeScope(domain.Process{
		Identity:   domain.Credentials{UIDMap: "0 0 4294967295\n"},
		Namespaces: map[string]string{"user": "user:[999]"},
	}); got != "unverified_userns" {
		t.Fatalf("unverified_userns scope = %q", got)
	}

	// CTR-001: invalid proc identity, mismatch, CAP_SYS_MODULE + CAP_SYS_PTRACE in initial_userns
	hostID := domain.Hash("host", "ctr")
	snap1 := &domain.Snapshot{
		Host:     domain.Host{ID: hostID},
		Coverage: []domain.Coverage{{Collector: "process", Complete: true}},
		Processes: []domain.Process{
			{ID: "", PID: 0, Name: "bad"},
			{ID: "p-mis", PID: 2, Name: "mis", Capabilities: map[string]uint64{"CapEff": 0}},
			{
				ID:           "p-priv",
				PID:          1,
				Name:         "priv",
				Capabilities: map[string]uint64{"CapEff": (1 << 16) | (1 << 19)},
				Identity:     domain.Credentials{UIDMap: "0 0 4294967295\n"},
				Namespaces:   map[string]string{"user": "user:[4026531837]"},
			},
		},
		Observations: []domain.Observation{
			domain.Fact("p-mis", "capability.mask", "0x1", "proc", "proc", domain.Observed, now),
			domain.Fact("p-priv", "capability.mask", "0x90000", "proc", "proc", domain.Observed, now),
		},
	}
	out1 := evalCTR001Capabilities(&EvalContext{Snapshot: snap1})
	if out1.Status != domain.ControlFail {
		t.Fatalf("CTR-001 expected Fail, got %+v", out1)
	}

	// CTR-002: invalid proc identity, inconsistent seccomp/nnp, seccomp=0+nnp=1, seccomp=2+nnp=0, unrecognized seccomp=9, missing PID 1
	snap2 := &domain.Snapshot{
		Host:     domain.Host{ID: hostID},
		Coverage: []domain.Coverage{{Collector: "process", Complete: true}},
		Processes: []domain.Process{
			{ID: "", PID: 0, Name: "bad"},
			{ID: "p-incons", PID: 2, Name: "incons", Seccomp: 2, NoNewPrivs: 1},
			{ID: "p-nosec", PID: 3, Name: "nosec", Seccomp: 0, NoNewPrivs: 1},
			{ID: "p-nonnp", PID: 4, Name: "nonnp", Seccomp: 2, NoNewPrivs: 0},
			{ID: "p-weird", PID: 5, Name: "weird", Seccomp: 9, NoNewPrivs: 1},
		},
		Observations: []domain.Observation{
			domain.Fact("p-incons", "isolation.seccomp", "0", "proc", "proc", domain.Observed, now),
			domain.Fact("p-incons", "isolation.no_new_privs", "0", "proc", "proc", domain.Observed, now),
			domain.Fact("p-nosec", "isolation.seccomp", "0", "proc", "proc", domain.Observed, now),
			domain.Fact("p-nosec", "isolation.no_new_privs", "1", "proc", "proc", domain.Observed, now),
			domain.Fact("p-nonnp", "isolation.seccomp", "2", "proc", "proc", domain.Observed, now),
			domain.Fact("p-nonnp", "isolation.no_new_privs", "0", "proc", "proc", domain.Observed, now),
			domain.Fact("p-weird", "isolation.seccomp", "9", "proc", "proc", domain.Observed, now),
			domain.Fact("p-weird", "isolation.no_new_privs", "1", "proc", "proc", domain.Observed, now),
		},
	}
	out2 := evalCTR002NoNewPrivsSeccomp(&EvalContext{Snapshot: snap2})
	if out2.Status != domain.ControlFail {
		t.Fatalf("CTR-002 expected Fail, got %+v", out2)
	}
	// Missing PID 1 case
	snap2NoPID1 := &domain.Snapshot{
		Host:      domain.Host{ID: hostID},
		Coverage:  []domain.Coverage{{Collector: "process", Complete: true}},
		Processes: []domain.Process{{ID: "p2", PID: 2, Name: "worker", Seccomp: 2, NoNewPrivs: 1}},
		Observations: []domain.Observation{
			domain.Fact("p2", "isolation.seccomp", "2", "proc", "proc", domain.Observed, now),
			domain.Fact("p2", "isolation.no_new_privs", "1", "proc", "proc", domain.Observed, now),
		},
	}
	if out := evalCTR002NoNewPrivsSeccomp(&EvalContext{Snapshot: snap2NoPID1}); out.Status != domain.ControlUnknown {
		t.Fatalf("CTR-002 without PID 1 expected Unknown, got %+v", out)
	}

	// CTR-003: invalid proc, euid mismatch, uid_map mismatch, uid_map obs fallback, euid=0 missing euid obs with other obs, missing PID 1
	snap3 := &domain.Snapshot{
		Host:     domain.Host{ID: hostID},
		Coverage: []domain.Coverage{{Collector: "process", Complete: true}},
		Processes: []domain.Process{
			{ID: "", PID: 0, Name: "bad"},
			{ID: "p-euid-mis", PID: 2, Name: "mis", Identity: domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, UIDMap: "0 100000 65536"}},
			{ID: "p-obsmap", PID: 3, Name: "obsmap", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
			{ID: "p-noobs", PID: 4, Name: "noobs", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
		},
		Observations: []domain.Observation{
			domain.Fact("p-euid-mis", "identity.euid", "999", "proc", "proc", domain.Observed, now),
			domain.Fact("p-euid-mis", "identity.uid_map", "0 0 100", "proc", "proc", domain.Observed, now),
			domain.Fact("p-obsmap", "identity.euid", "0", "proc", "proc", domain.Observed, now),
			domain.Fact("p-obsmap", "identity.uid_map", "0 100000 65536", "proc", "proc", domain.Observed, now),
		},
	}
	out3 := evalCTR003NonRoot(&EvalContext{Snapshot: snap3})
	if out3.Status != domain.ControlUnknown {
		t.Fatalf("CTR-003 expected Unknown, got %+v", out3)
	}
	// Missing PID 1 with non-root worker
	snap3NoPID1 := &domain.Snapshot{
		Host:      domain.Host{ID: hostID},
		Coverage:  []domain.Coverage{{Collector: "process", Complete: true}},
		Processes: []domain.Process{{ID: "p2", PID: 2, Name: "worker", Identity: domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}}}},
		Observations: []domain.Observation{
			domain.Fact("p2", "identity.euid", "1000", "proc", "proc", domain.Observed, now),
		},
	}
	if out := evalCTR003NonRoot(&EvalContext{Snapshot: snap3NoPID1}); out.Status != domain.ControlUnknown || !strings.Contains(out.Reason, "PID 1") {
		t.Fatalf("CTR-003 without PID 1 = %+v", out)
	}
}

func TestCatalogBaseAndExtendedEvaluators(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	hostID := domain.Hash("host", "cat")

	// Direct helper tests: env(), obsInt non-integer, evalObs NotApplicable, evalIntMin/Max/Range.
	ctxHelper := &EvalContext{
		Obs: map[string]domain.Observation{
			"platform.environment": domain.Fact(hostID, "platform.environment", "wsl2", "p", "p", domain.Observed, now),
			"k.badint":             domain.Fact(hostID, "k.badint", "abc", "p", "p", domain.Observed, now),
			"k.na":                 domain.Fact(hostID, "k.na", "n/a", "p", "p", domain.NotApplicable, now),
			"k.five":               domain.Fact(hostID, "k.five", "5", "p", "p", domain.Observed, now),
		},
	}
	if ctxHelper.env() != "wsl2" {
		t.Fatalf("env() = %q", ctxHelper.env())
	}
	if _, ok, _ := ctxHelper.obsInt("k.badint"); ok {
		t.Fatalf("obsInt on non-int should fail")
	}
	if out := evalEq("k.na", "1")(ctxHelper); out.Status != domain.ControlNotApplicable {
		t.Fatalf("NotApplicable obs = %s", out.Status)
	}
	if out := evalIntMin("k.five", 3)(ctxHelper); out.Status != domain.ControlPass {
		t.Fatalf("evalIntMin pass = %s", out.Status)
	}
	if out := evalIntMin("k.five", 10)(ctxHelper); out.Status != domain.ControlFail {
		t.Fatalf("evalIntMin fail = %s", out.Status)
	}
	if out := evalIntMin("k.badint", 1)(ctxHelper); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("evalIntMin non-int = %s (%s)", out.Status, out.ReasonCode)
	}
	if out := evalIntMax("k.badint", 10)(ctxHelper); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("evalIntMax non-int = %s (%s)", out.Status, out.ReasonCode)
	}
	negCtx := &EvalContext{Obs: map[string]domain.Observation{"k.neg": {ID: "neg", Key: "k.neg", Value: "-1", State: domain.Observed}}}
	if out := evalIntMax("k.neg", 10)(negCtx); out.Status != domain.ControlFail {
		t.Fatalf("evalIntMax negative against a non-negative maximum expected FAIL, got %s (%s)", out.Status, out.Reason)
	}
	if out := evalIntMax("k.neg", -1)(negCtx); out.Status != domain.ControlPass {
		t.Fatalf("evalIntMax -1 against maximum -1 expected PASS, got %s (%s)", out.Status, out.Reason)
	}
	if out := evalIntRange("k.five", 1, 10)(ctxHelper); out.Status != domain.ControlPass {
		t.Fatalf("evalIntRange pass = %s", out.Status)
	}
	if out := evalIntRange("k.five", 10, 20)(ctxHelper); out.Status != domain.ControlFail {
		t.Fatalf("evalIntRange fail = %s", out.Status)
	}
	if out := evalIntRange("k.badint", 1, 10)(ctxHelper); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("evalIntRange non-int = %s (%s)", out.Status, out.ReasonCode)
	}

	makeObs := func(kv map[string]string) map[string]domain.Observation {
		out := make(map[string]domain.Observation, len(kv))
		for k, v := range kv {
			out[k] = domain.Fact(hostID, k, v, "test", "test", domain.Observed, now)
		}
		return out
	}

	specByID := map[string]ControlSpec{}
	for _, sp := range Catalog() {
		specByID[sp.ID] = sp
	}

	// Pass & Fail matrix across base + extended catalog controls.
	matrix := []struct {
		id   string
		env  string
		pass map[string]string
		fail map[string]string
	}{
		{"LASA-KRN-016", "native", map[string]string{"kernel.security.lockdown": "none [integrity] confidentiality"}, map[string]string{"kernel.security.lockdown": "[none] integrity"}},
		{"LASA-NET-001", "native", map[string]string{"firewall.active": "true", "firewall.backend": "nftables", "firewall.netns": "net:[1]"}, map[string]string{"firewall.active": "false", "firewall.persistent_configured": "true"}},
		{"LASA-NET-002", "native", map[string]string{"firewall.default_input_deny": "true"}, map[string]string{"firewall.default_input_deny": "false", "firewall.ipv4.input_posture": "accept", "firewall.ipv6.input_posture": "accept"}},
		{"LASA-NET-017", "native", map[string]string{"firewall.drift_count": "0"}, map[string]string{"firewall.drift_count": "2", "firewall.drift_detail": "rule drift"}},
		{"LASA-NET-018", "native", map[string]string{"firewall.listeners_allowed_count": "0"}, map[string]string{"firewall.listeners_allowed_count": "1", "firewall.listeners_allowed_detail": "tcp/80"}},
		{"LASA-MNT-001", "native", map[string]string{"mount.tmp.separate": "1", "mount.tmp.nodev": "1", "mount.tmp.nosuid": "1"}, map[string]string{"mount.tmp.separate": "0", "mount.tmp.nodev": "1", "mount.tmp.nosuid": "1"}},
		{"LASA-MNT-003", "native", map[string]string{"mount.dev_shm.nodev": "1", "mount.dev_shm.nosuid": "1", "mount.dev_shm.noexec": "1"}, map[string]string{"mount.dev_shm.nodev": "1", "mount.dev_shm.nosuid": "1", "mount.dev_shm.noexec": "0"}},
		{"LASA-MNT-004", "native", map[string]string{"mount.var_tmp.separate": "1", "mount.var_tmp.nodev": "1", "mount.var_tmp.nosuid": "1"}, map[string]string{"mount.var_tmp.separate": "0", "mount.var_tmp.nodev": "1", "mount.var_tmp.nosuid": "1"}},
		{"LASA-LOG-002", "native", map[string]string{"audit.covers_identity": "1", "audit.covers_sudo": "1", "audit.covers_modules": "1"}, map[string]string{"audit.covers_identity": "1", "audit.covers_sudo": "0", "audit.covers_modules": "1"}},
		{"LASA-BOOT-004", "native", map[string]string{"boot.cmdline_mitigations_off": "0", "boot.cmdline_mac_disabled": "0"}, map[string]string{"boot.cmdline_mitigations_off": "1", "boot.cmdline_mac_disabled": "0"}},
		{"LASA-INT-001", "native", map[string]string{"fim.pkg_mismatch_count": "0", "fim.pkg_missing_count": "0", "fim.pkg_complete": "true", "fim.pkg_verified_count": "5", "fim.pkg_provider": "dpkg"}, map[string]string{"fim.pkg_mismatch_count": "1", "fim.pkg_missing_count": "0", "fim.pkg_mismatch_detail": "/bin/su"}},
		{"LASA-INT-004", "native", map[string]string{"fim.baseline_mismatch_count": "0", "fim.baseline_missing_count": "0", "fim.baseline_complete": "true", "fim.baseline_verified_count": "3"}, map[string]string{"fim.baseline_mismatch_count": "0", "fim.baseline_missing_count": "1", "fim.baseline_missing_detail": "/etc/a"}},
		{"LASA-WSL-001", "wsl2", map[string]string{"wsl.interop_enabled": "false", "wsl.runtime_interop_enabled": "false"}, map[string]string{"wsl.interop_enabled": "true", "wsl.runtime_interop_enabled": "false"}},
		{"LASA-WSL-002", "wsl2", map[string]string{"wsl.append_windows_path": "false", "wsl.runtime_windows_path_entries": "0"}, map[string]string{"wsl.append_windows_path": "true", "wsl.runtime_windows_path_entries": "2"}},
		{"LASA-WSL-003", "wsl2", map[string]string{"wsl.automount_enabled": "true", "wsl.automount_metadata": "true", "wsl.windows_mounts_without_metadata": "0", "wsl.windows_mounts": "1"}, map[string]string{"wsl.automount_enabled": "true", "wsl.automount_metadata": "false", "wsl.windows_mounts_without_metadata": "0", "wsl.windows_mounts": "1"}},
		{"LASA-WSL-005", "wsl2", map[string]string{"wsl.systemd_enabled": "true", "wsl.runtime_systemd_active": "true"}, map[string]string{"wsl.systemd_enabled": "false", "wsl.runtime_systemd_active": "false"}},
		{"LASA-WSL-006", "wsl2", map[string]string{"wsl.config_runtime_drift_count": "0"}, map[string]string{"wsl.config_runtime_drift_count": "1", "wsl.config_runtime_drift_detail": "interop"}},
		{"LASA-WSL-007", "wsl2", map[string]string{"firewall.active": "true", "firewall.default_input_deny": "true"}, map[string]string{"firewall.active": "true", "firewall.default_input_deny": "false"}},
		// Extended catalog controls
		{"LASA-KRN-021", "native", map[string]string{"kernel.unsigned_modules_count": "0", "kernel.out_of_tree_modules_count": "0"}, map[string]string{"kernel.unsigned_modules_count": "1", "kernel.out_of_tree_modules_count": "0"}},
		{"LASA-KRN-022", "native", map[string]string{"kernel.build.strict_kernel_rwx": "1", "kernel.build.strict_module_rwx": "1"}, map[string]string{"kernel.build.strict_kernel_rwx": "1", "kernel.build.strict_module_rwx": "0"}},
		{"LASA-KRN-023", "native", map[string]string{"kernel.build.kaslr": "1", "kernel.build.stackprotector_strong": "1"}, map[string]string{"kernel.build.kaslr": "0", "kernel.build.stackprotector_strong": "1"}},
		{"LASA-AUTH-014", "native", map[string]string{"auth.sssd_configured": "1", "auth.sssd_ldap_tls_weak": "0"}, map[string]string{"auth.sssd_configured": "1", "auth.sssd_ldap_tls_weak": "1"}},
		{"LASA-AUTH-015", "native", map[string]string{"auth.krb5_keytab_present": "1", "auth.krb5_keytab_unsafe_perms": "0"}, map[string]string{"auth.krb5_keytab_present": "1", "auth.krb5_keytab_unsafe_perms": "1"}},
		{"LASA-SSH-018", "native", map[string]string{"ssh.permit_tunnel": "no", "ssh.gateway_ports": "no"}, map[string]string{"ssh.permit_tunnel": "yes", "ssh.gateway_ports": "no"}},
		{"LASA-SSH-020", "native", map[string]string{"ssh.authorized_keys_command": "/usr/bin/keys", "ssh.authorized_keys_command_unsafe": "0"}, map[string]string{"ssh.authorized_keys_command": "/usr/bin/keys", "ssh.authorized_keys_command_unsafe": "1"}},
		{"LASA-SUDO-009", "native", map[string]string{"priv.doas_installed": "1", "priv.doas_nopass_unrestricted": "0"}, map[string]string{"priv.doas_installed": "1", "priv.doas_nopass_unrestricted": "1"}},
		{"LASA-SUDO-010", "native", map[string]string{"priv.polkit_rules_count": "2", "priv.polkit_writable_rules": "0", "priv.polkit_unconditional_allow": "0"}, map[string]string{"priv.polkit_rules_count": "2", "priv.polkit_writable_rules": "1", "priv.polkit_unconditional_allow": "0"}},
		{"LASA-SUDO-011", "native", map[string]string{"priv.dbus_broad_default_policies": "0"}, map[string]string{"priv.dbus_broad_default_policies": "1"}},
		{"LASA-SVC-012", "native", map[string]string{"svc.missing_private_tmp_count": "0", "svc.missing_private_devices_count": "0"}, map[string]string{"svc.missing_private_tmp_count": "1", "svc.missing_private_devices_count": "0"}},
		{"LASA-SVC-015", "native", map[string]string{"svc.missing_syscall_filter_count": "0", "svc.missing_restrict_suid_sgid_count": "0"}, map[string]string{"svc.missing_syscall_filter_count": "1", "svc.missing_restrict_suid_sgid_count": "0"}},
		{"LASA-SVC-013", "native", map[string]string{"svc.missing_private_devices_count": "0"}, map[string]string{"svc.missing_private_devices_count": "1"}},
		{"LASA-SVC-016", "native", map[string]string{"svc.missing_restrict_suid_sgid_count": "0"}, map[string]string{"svc.missing_restrict_suid_sgid_count": "1"}},
		{"LASA-LOG-008", "native", map[string]string{"audit.kernel_enabled": "1"}, map[string]string{"audit.kernel_enabled": "0"}},
		{"LASA-LOG-010", "native", map[string]string{"log.remote_forwarding": "1", "log.remote_forwarding_tls": "1"}, map[string]string{"log.remote_forwarding": "1", "log.remote_forwarding_tls": "0"}},
		{"LASA-BOOT-005", "native", map[string]string{"boot.uefi_setup_mode": "0"}, map[string]string{"boot.uefi_setup_mode": "1"}},
		{"LASA-ELF-001", "native", map[string]string{"elf.binaries_audited": "3", "elf.executable_stack_count": "0"}, map[string]string{"elf.binaries_audited": "3", "elf.executable_stack_count": "1"}},
		{"LASA-ELF-002", "native", map[string]string{"elf.binaries_audited": "3", "elf.unsafe_rpath_count": "0"}, map[string]string{"elf.binaries_audited": "3", "elf.unsafe_rpath_count": "1"}},
		{"LASA-ELF-004", "native", map[string]string{"pkg.ldso_unsafe_paths_count": "0"}, map[string]string{"pkg.ldso_unsafe_paths_count": "1"}},
		{"LASA-TLS-001", "native", map[string]string{"tls.certs_scanned": "2", "tls.expired_certs_count": "0"}, map[string]string{"tls.certs_scanned": "2", "tls.expired_certs_count": "1"}},
		{"LASA-TLS-002", "native", map[string]string{"tls.certs_scanned": "2", "tls.weak_sig_certs_count": "0", "tls.weak_key_certs_count": "0"}, map[string]string{"tls.certs_scanned": "2", "tls.weak_sig_certs_count": "1", "tls.weak_key_certs_count": "0"}},
		{"LASA-WKL-001", "native", map[string]string{"workload.web_proxy_issues_count": "0"}, map[string]string{"workload.web_proxy_issues_count": "1"}},
		{"LASA-WKL-002", "native", map[string]string{"workload.database_issues_count": "0"}, map[string]string{"workload.database_issues_count": "1"}},
		{"LASA-WKL-003", "native", map[string]string{"workload.cache_issues_count": "0"}, map[string]string{"workload.cache_issues_count": "1"}},
		{"LASA-WKL-004", "native", map[string]string{"workload.search_broker_issues_count": "0"}, map[string]string{"workload.search_broker_issues_count": "1"}},
		{"LASA-WKL-005", "native", map[string]string{"workload.fileshare_issues_count": "0"}, map[string]string{"workload.fileshare_issues_count": "1"}},
		{"LASA-WKL-006", "native", map[string]string{"workload.dns_mail_issues_count": "0"}, map[string]string{"workload.dns_mail_issues_count": "1"}},
		{"LASA-WKL-007", "native", map[string]string{"workload.obs_cicd_issues_count": "0"}, map[string]string{"workload.obs_cicd_issues_count": "1"}},
		{"LASA-WKL-008", "native", map[string]string{"workload.virtualization_issues_count": "0"}, map[string]string{"workload.virtualization_issues_count": "1"}},
		{"LASA-CLD-001", "native", map[string]string{"cloud.cloud_init_present": "1", "cloud.cloud_init_insecure_ssh": "0"}, map[string]string{"cloud.cloud_init_present": "1", "cloud.cloud_init_insecure_ssh": "1"}},
		{"LASA-DSK-001", "native", map[string]string{"desktop.display_manager_present": "1", "desktop.autologin_enabled": "0"}, map[string]string{"desktop.display_manager_present": "1", "desktop.autologin_enabled": "1"}},
	}

	for _, tc := range matrix {
		sp, ok := specByID[tc.id]
		if !ok {
			t.Fatalf("missing control spec %s", tc.id)
		}
		snap := &domain.Snapshot{Host: domain.Host{ID: hostID, OS: "linux"}, Platform: &domain.PlatformInfo{Environment: tc.env}}
		pCtx := &EvalContext{Snapshot: snap, Obs: makeObs(tc.pass)}
		if sp.Applicable != nil {
			if okApp, reason := sp.Applicable(pCtx); !okApp {
				t.Fatalf("%s unexpectedly not applicable: %s", tc.id, reason)
			}
		}
		if out := sp.Evaluate(pCtx); out.Status != domain.ControlPass {
			t.Fatalf("%s pass case = %s (%s)", tc.id, out.Status, out.Reason)
		}
		fCtx := &EvalContext{Snapshot: snap, Obs: makeObs(tc.fail)}
		if out := sp.Evaluate(fCtx); out.Status != domain.ControlFail {
			t.Fatalf("%s fail case = %s (%s)", tc.id, out.Status, out.Reason)
		}
	}

	// Extra edge branches: LASA-NET-001/002 unknown with ErrorCode & value, LASA-LOG-002 perm denied & auditd not installed,
	// LASA-CTR-004 pass, LASA-PKG-004 unavailable reason + distro uncovered + incomplete packages, LASA-INT-001/004 unknown/0-verified,
	// LASA-WSL-001 missing cfg, LASA-WSL-003 automount=false (unknown/0/>0), LASA-SUDO-010 & LASA-TLS-002 unknown.
	if out := specByID["LASA-NET-001"].Evaluate(&EvalContext{Obs: map[string]domain.Observation{
		"firewall.active": {State: domain.Unknown, Value: "partial"},
	}}); out.Status != domain.ControlUnknown {
		t.Fatalf("NET-001 unknown value = %s", out.Status)
	}
	if out := specByID["LASA-NET-001"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"firewall.active": "false"})}); out.Status != domain.ControlFail {
		t.Fatalf("NET-001 inactive = %s", out.Status)
	}
	if out := specByID["LASA-NET-002"].Evaluate(&EvalContext{Obs: map[string]domain.Observation{
		"firewall.default_input_deny": {State: domain.Unknown, ErrorCode: "PERMISSION_DENIED"},
	}}); out.Status != domain.ControlUnknown {
		t.Fatalf("NET-002 perm denied = %s", out.Status)
	}
	if out := specByID["LASA-NET-002"].Evaluate(&EvalContext{Obs: map[string]domain.Observation{
		"firewall.default_input_deny": {State: domain.Unknown, Value: "unsupported_expr"},
	}}); out.Status != domain.ControlUnknown {
		t.Fatalf("NET-002 unknown val = %s", out.Status)
	}
	if out := specByID["LASA-LOG-002"].Evaluate(&EvalContext{Obs: map[string]domain.Observation{
		"audit.covers_identity": {State: domain.Unknown, ErrorCode: "PERMISSION_DENIED"},
	}}); out.Status != domain.ControlUnknown {
		t.Fatalf("LOG-002 perm denied = %s", out.Status)
	}
	if out := specByID["LASA-LOG-002"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"audit.installed": "0"})}); out.Status != domain.ControlFail {
		t.Fatalf("LOG-002 not installed = %s", out.Status)
	}
	if out := specByID["LASA-CTR-004"].Evaluate(&EvalContext{Snapshot: &domain.Snapshot{
		Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
		Files:    []domain.File{{Path: "/etc/hosts"}},
	}}); out.Status != domain.ControlPass {
		t.Fatalf("CTR-004 pass = %s", out.Status)
	}
	if out := specByID["LASA-PKG-004"].Evaluate(&EvalContext{Snapshot: &domain.Snapshot{VulnDB: &domain.VulnDBStatus{Available: false, Reason: "missing db"}}}); out.Status != domain.ControlUnknown {
		t.Fatalf("PKG-004 unavailable reason = %s", out.Status)
	}
	if out := specByID["LASA-PKG-004"].Evaluate(&EvalContext{Snapshot: &domain.Snapshot{VulnDB: &domain.VulnDBStatus{Available: true, DistroCovered: false, Reason: "no distro"}}}); out.Status != domain.ControlUnknown {
		t.Fatalf("PKG-004 distro uncovered = %s", out.Status)
	}
	if out := specByID["LASA-PKG-004"].Evaluate(&EvalContext{Snapshot: &domain.Snapshot{
		VulnDB:   &domain.VulnDBStatus{Available: true, DistroCovered: true},
		Packages: []domain.Package{{Name: "bash"}},
		Coverage: []domain.Coverage{{Collector: "packages", Complete: false}},
	}}); out.Status != domain.ControlUnknown {
		t.Fatalf("PKG-004 incomplete pkg = %s", out.Status)
	}
	if out := specByID["LASA-INT-001"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"fim.pkg_mismatch_count": "0", "fim.pkg_complete": "false"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("INT-001 incomplete = %s", out.Status)
	}
	if out := specByID["LASA-INT-001"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"fim.pkg_mismatch_count": "0", "fim.pkg_complete": "true", "fim.pkg_verified_count": "0"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("INT-001 zero verified = %s", out.Status)
	}
	if out := specByID["LASA-INT-004"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"fim.baseline_mismatch_count": "0", "fim.baseline_complete": "false"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("INT-004 incomplete = %s", out.Status)
	}
	if out := specByID["LASA-INT-004"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"fim.baseline_mismatch_count": "0", "fim.baseline_complete": "true", "fim.baseline_verified_count": "0"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("INT-004 zero verified = %s", out.Status)
	}
	if out := specByID["LASA-WSL-001"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"wsl.runtime_interop_enabled": "false"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("WSL-001 missing cfg = %s", out.Status)
	}
	if out := specByID["LASA-WSL-003"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"wsl.automount_enabled": "false", "wsl.automount_metadata": "false", "wsl.windows_mounts_without_metadata": "0"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("WSL-003 automount=false missing win_mounts = %s", out.Status)
	}
	if out := specByID["LASA-WSL-003"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"wsl.automount_enabled": "false", "wsl.automount_metadata": "false", "wsl.windows_mounts_without_metadata": "0", "wsl.windows_mounts": "0"})}); out.Status != domain.ControlPass {
		t.Fatalf("WSL-003 automount=false 0 mounts = %s", out.Status)
	}
	if out := specByID["LASA-WSL-003"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"wsl.automount_enabled": "false", "wsl.automount_metadata": "false", "wsl.windows_mounts_without_metadata": "0", "wsl.windows_mounts": "2"})}); out.Status != domain.ControlPass {
		t.Fatalf("WSL-003 automount=false 2 mounts w/meta = %s", out.Status)
	}
	if out := specByID["LASA-SUDO-010"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"priv.polkit_rules_count": "1"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("SUDO-010 unknown = %s", out.Status)
	}
	if out := specByID["LASA-TLS-002"].Evaluate(&EvalContext{Obs: makeObs(map[string]string{"tls.certs_scanned": "1"})}); out.Status != domain.ControlUnknown {
		t.Fatalf("TLS-002 unknown = %s", out.Status)
	}
}
