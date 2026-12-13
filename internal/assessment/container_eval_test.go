package assessment

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func evalContainerControl(snap *domain.Snapshot, id string) domain.ControlResult {
	res, _, _ := Evaluate(snap, Options{Baseline: "container"})
	for _, r := range res {
		if r.ID == id {
			return r
		}
	}
	return domain.ControlResult{}
}

func procEvidence(p domain.Process, now time.Time) []domain.Observation {
	var obs []domain.Observation
	obs = append(obs,
		domain.Fact(p.ID, "isolation.seccomp", fmt.Sprintf("%d", p.Seccomp), "/proc/status", "process", domain.Observed, now),
		domain.Fact(p.ID, "isolation.no_new_privs", fmt.Sprintf("%d", p.NoNewPrivs), "/proc/status", "process", domain.Observed, now),
		domain.Fact(p.ID, "identity.euid", fmt.Sprintf("%d", p.Identity.UID[1]), "/proc/status", "process", domain.Observed, now),
	)
	if p.Capabilities != nil {
		if v, ok := p.Capabilities["CapEff"]; ok {
			obs = append(obs, domain.Fact(p.ID, "capability.mask", fmt.Sprintf("%x", v), "/proc/status", "process", domain.Observed, now))
		}
	}
	if p.Identity.UIDMap != "" {
		obs = append(obs, domain.Fact(p.ID, "identity.uid_map", p.Identity.UIDMap, "/proc/uid_map", "process", domain.Observed, now))
	}
	return obs
}

func TestContainerControlSemanticsAndAggregateResourceConsistency(t *testing.T) {
	now := time.Now().UTC()
	baseSnap := func(procs []domain.Process, env string, procComplete bool, includeObs bool) *domain.Snapshot {
		s := &domain.Snapshot{
			Host:      domain.Host{ID: "ctr-1"},
			Platform:  &domain.PlatformInfo{Environment: env},
			Processes: procs,
			Coverage:  []domain.Coverage{{Collector: "process", Complete: procComplete}},
		}
		if includeObs {
			for _, p := range procs {
				s.Observations = append(s.Observations, procEvidence(p, now)...)
			}
		}
		return s
	}

	// 1. Non-root process (UID 1000) WITH CAP_SYS_ADMIN -> LASA-CTR-001 FAIL, LASA-CTR-003 PASS!
	p1 := domain.Process{
		ID: "p1", PID: 1, Name: "worker",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, UIDMap: "0 100000 65536\n"},
		Capabilities: map[string]uint64{"CapEff": 1 << 21},
		Namespaces:   map[string]string{"user": "user:[4026532999]"},
		Seccomp:      2, NoNewPrivs: 1,
	}
	s1 := baseSnap([]domain.Process{p1}, "container", true, true)
	c1 := evalContainerControl(s1, "LASA-CTR-001")
	c3 := evalContainerControl(s1, "LASA-CTR-003")
	if c1.Status != domain.ControlFail || !strings.Contains(c1.ResourceOutcomes[0].Reason, "remapped user namespace") {
		t.Fatalf("remapped userns CAP_SYS_ADMIN must FAIL LASA-CTR-001 with userns-scoped qualification, got %+v", c1)
	}
	if c3.Status != domain.ControlPass || c3.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("non-root PID 1 with observed identity.euid must PASS LASA-CTR-003, got %+v", c3)
	}

	// 2. UID 0 process WITHOUT excessive caps -> LASA-CTR-001 PASS, LASA-CTR-003 FAIL!
	p2 := domain.Process{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{0, 0, 0, 0}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 1,
	}
	s2 := baseSnap([]domain.Process{p2}, "container", true, true)
	if r := evalContainerControl(s2, "LASA-CTR-001"); r.Status != domain.ControlPass || r.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("UID 0 without excessive caps and verified capability.mask must PASS LASA-CTR-001, got %+v", r)
	}
	if r := evalContainerControl(s2, "LASA-CTR-003"); r.Status != domain.ControlFail || r.ResourceOutcomes[0].Status != domain.ControlFail {
		t.Fatalf("UID 0 without userns remapping must FAIL LASA-CTR-003, got %+v", r)
	}

	// 3. Rootless workload with UID mapping (0 -> 100000) AND observed identity.uid_map -> LASA-CTR-003 PASS!
	p3 := domain.Process{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{0, 0, 0, 0}, UIDMap: "0 100000 65536\n"},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      1, NoNewPrivs: 1, // seccomp strict mode (1)
	}
	s3 := baseSnap([]domain.Process{p3}, "container", true, true)
	if r := evalContainerControl(s3, "LASA-CTR-003"); r.Status != domain.ControlPass || r.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("UID 0 remapped to 100000 with observed uid_map must PASS LASA-CTR-003, got %+v", r)
	}
	if r := evalContainerControl(s3, "LASA-CTR-002"); r.Status != domain.ControlPass || !strings.Contains(r.ResourceOutcomes[0].Actual, "strict") {
		t.Fatalf("seccomp=1 must be explicitly distinguished as strict mode, got %+v", r)
	}

	// 4. CRITICAL REGRESSION: safe-looking struct fields (Seccomp=2, NoNewPrivs=1, CapEff=0, UID=1000)
	// WITH MISSING OBSERVATIONS MUST NEVER PRODUCE PASS (must return UNKNOWN)!
	pNoObs := domain.Process{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 1,
	}
	sNoObs := baseSnap([]domain.Process{pNoObs}, "container", true, false)
	for _, id := range []string{"LASA-CTR-001", "LASA-CTR-002", "LASA-CTR-003"} {
		if r := evalContainerControl(sNoObs, id); r.Status != domain.ControlUnknown {
			t.Errorf("FALSE PASS: %s returned %s without supporting observations!", id, r.Status)
		}
	}

	// 5. Rootless-container with ZERO processes MUST return UNKNOWN (never PASS!)
	sEmptyRootless := baseSnap(nil, "rootless-container", true, false)
	if r := evalContainerControl(sEmptyRootless, "LASA-CTR-003"); r.Status != domain.ControlUnknown {
		t.Fatalf("rootless-container with 0 processes must return UNKNOWN for LASA-CTR-003, got %+v", r)
	}

	// 6. Conflicting observations for the same subject+key MUST return UNKNOWN (never PASS!)
	sConflict := baseSnap([]domain.Process{pNoObs}, "container", true, true)
	sConflict.Observations = append(sConflict.Observations,
		domain.Fact("p1", "isolation.seccomp", "0", "/proc/other", "process", domain.Observed, now),
	)
	if r := evalContainerControl(sConflict, "LASA-CTR-002"); r.Status != domain.ControlUnknown {
		t.Fatalf("conflicting isolation.seccomp observations must return UNKNOWN, got %+v", r)
	}

	// 7. Missing process coverage record MUST prevent aggregate PASS!
	sMissingCov := baseSnap([]domain.Process{pNoObs}, "container", true, true)
	sMissingCov.Coverage = nil
	for _, id := range []string{"LASA-CTR-001", "LASA-CTR-002", "LASA-CTR-003"} {
		if r := evalContainerControl(sMissingCov, id); r.Status != domain.ControlUnknown {
			t.Errorf("missing process collector coverage must return UNKNOWN for %s, got %+v", id, r)
		}
	}

	// 8. FS-004 safe-looking struct fields WITHOUT file.metadata observation MUST return UNKNOWN!
	sFSNoObs := &domain.Snapshot{
		Host:     domain.Host{ID: "h-fs"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files:    []domain.File{{ID: "f1", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved}},
	}
	resFS, _, _ := Evaluate(sFSNoObs, Options{Baseline: "server"})
	for _, r := range resFS {
		if r.ID == "LASA-FS-004" && r.Status != domain.ControlUnknown {
			t.Fatalf("LASA-FS-004 without file.metadata observation must yield UNKNOWN, got %+v", r)
		}
	}

	// 9. UID map observation mismatching struct UIDMap MUST yield UNKNOWN (never PASS!)
	pRootlessMismatch := domain.Process{
		ID: "p-rm", PID: 1, Name: "app",
		Identity: domain.Credentials{
			UID:    [4]uint32{0, 0, 0, 0},
			UIDMap: "0 100000 65536",
		},
		Capabilities: map[string]uint64{"CapEff": 0},
	}
	sMapMismatch := baseSnap([]domain.Process{pRootlessMismatch}, "rootless-container", true, true)
	sMapMismatch.Observations = append(sMapMismatch.Observations,
		domain.Fact("p-rm", "identity.uid_map", "0 0 4294967295", "/proc/1/uid_map", "process", domain.Observed, now),
	)
	if r := evalContainerControl(sMapMismatch, "LASA-CTR-003"); r.Status != domain.ControlUnknown {
		t.Fatalf("uid_map observation conflicting with process UIDMap must yield UNKNOWN, got %+v", r)
	}

	// 10. Zero-valued ACL ("") on FS-004 MUST yield UNKNOWN, and permissive non-root ACL MUST yield FAIL!
	sFSZeroACL := &domain.Snapshot{
		Host:     domain.Host{ID: "h-acl"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files:    []domain.File{{ID: "f-z", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, ACL: ""}},
		Observations: []domain.Observation{
			domain.Fact("f-z", "file.metadata", "0755", "/usr/bin", "filesystem", domain.Observed, now),
		},
	}
	resZ, _, _ := Evaluate(sFSZeroACL, Options{Baseline: "server"})
	for _, r := range resZ {
		if r.ID == "LASA-FS-004" && r.Status != domain.ControlUnknown {
			t.Fatalf("LASA-FS-004 with zero-valued ACL must yield UNKNOWN, got %+v", r)
		}
	}

	sFSPermACL := &domain.Snapshot{
		Host:     domain.Host{ID: "h-acl-fail"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files: []domain.File{{
			ID: "f-acl", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.Observed,
			ACLEntries: []domain.ACLEntry{
				{Tag: "user", ID: 1000, Perms: 0o7},
				{Tag: "mask", Perms: 0o7},
			},
		}},
		Observations: []domain.Observation{
			domain.Fact("f-acl", "file.metadata", "0755", "/usr/bin", "filesystem", domain.Observed, now),
		},
	}
	resACL, _, _ := Evaluate(sFSPermACL, Options{Baseline: "server"})
	for _, r := range resACL {
		if r.ID == "LASA-FS-004" && r.Status != domain.ControlFail {
			t.Fatalf("LASA-FS-004 with permissive non-root write ACL must yield FAIL, got %+v", r)
		}
	}

	// 11. Truncation beyond 64 retained resource outcomes MUST NOT hide a failing resource #65!
	var truncFiles []domain.File
	var truncObs []domain.Observation
	for i := 0; i < 64; i++ {
		fid := fmt.Sprintf("f-ok-%d", i)
		truncFiles = append(truncFiles, domain.File{
			ID: fid, Path: fmt.Sprintf("/usr/bin/tool-%d", i), Device: 1, Inode: uint64(500 + i), Capabilities: "cap_net_bind_service=ep",
		})
		truncObs = append(truncObs, domain.Fact(fid, "file.capability", "cap_net_bind_service=ep", "/usr/bin", "filesystem", domain.Observed, now))
	}
	truncFiles = append(truncFiles, domain.File{
		ID: "f-fail-65", Path: "/usr/bin/escalate", Device: 1, Inode: 999, Capabilities: "cap_sys_admin=ep",
	})
	truncObs = append(truncObs, domain.Fact("f-fail-65", "file.capability", "cap_sys_admin=ep", "/usr/bin/escalate", "filesystem", domain.Observed, now))
	sTrunc := &domain.Snapshot{
		Host:         domain.Host{ID: "h-trunc"},
		Platform:     &domain.PlatformInfo{Environment: "native"},
		Files:        truncFiles,
		Observations: truncObs,
		Coverage:     []domain.Coverage{{Collector: "filesystem", Complete: true}},
	}
	resTrunc, _, _ := Evaluate(sTrunc, Options{Baseline: "server"})
	for _, r := range resTrunc {
		if r.ID == "LASA-FS-005" {
			if r.Status != domain.ControlFail {
				t.Fatalf("resource #65 failing beyond 64-item display cap MUST fail aggregate LASA-FS-005, got %+v", r)
			}
			if r.ResourceCoverage == nil || !r.ResourceCoverage.Truncated || r.ResourceCoverage.Omitted != 1 {
				t.Fatalf("expected truncated ResourceCoverage with Omitted=1, got %+v", r.ResourceCoverage)
			}
		}
	}

	// 12. Missing filesystem collector coverage record MUST yield UNKNOWN (never PASS)!
	sNoFSCov := &domain.Snapshot{
		Host:     domain.Host{ID: "h-no-fscov"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files: []domain.File{
			{ID: "f1", Path: "/usr/bin", Device: 1, Inode: 10, Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved},
		},
		Observations: []domain.Observation{
			domain.Fact("f1", "file.metadata", "mode=040755 uid=0 gid=0 inode=10 device=1", "/usr/bin", "filesystem", domain.Observed, now),
		},
		// Coverage intentionally omits "filesystem"!
	}
	for _, r := range func() []domain.ControlResult { rs, _, _ := Evaluate(sNoFSCov, Options{Baseline: "server"}); return rs }() {
		if (r.ID == "LASA-FS-004" || r.ID == "LASA-FS-005" || r.ID == "LASA-FS-006") && r.Status == domain.ControlPass {
			t.Fatalf("%s MUST NOT PASS when filesystem collector coverage record is missing: %+v", r.ID, r)
		}
	}

	// 13. Invalid file identity (zero inode/device), conflicting file.metadata, conflicting file.acl_present,
	// unsupported ACL entry tag, and extended ACL missing mask MUST ALL yield UNKNOWN (never PASS)!
	fsNegCases := []struct {
		name string
		file domain.File
		obs  []domain.Observation
	}{
		{
			name: "zero_inode_device",
			file: domain.File{ID: "f-noid", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved},
			obs:  []domain.Observation{domain.Fact("f-noid", "file.metadata", "mode=040755 uid=0 gid=0", "/usr/bin", "filesystem", domain.Observed, now)},
		},
		{
			name: "conflicting_metadata_mode",
			file: domain.File{ID: "f-cm", Path: "/usr/bin", Device: 1, Inode: 11, Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved},
			obs:  []domain.Observation{domain.Fact("f-cm", "file.metadata", "mode=040777 uid=0 gid=0 inode=11 device=1", "/usr/bin", "filesystem", domain.Observed, now)},
		},
		{
			name: "conflicting_acl_present_obs",
			file: domain.File{ID: "f-ca", Path: "/usr/bin", Device: 1, Inode: 12, Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved},
			obs: []domain.Observation{
				domain.Fact("f-ca", "file.metadata", "mode=040755 uid=0 gid=0 inode=12 device=1", "/usr/bin", "filesystem", domain.Observed, now),
				domain.Fact("f-ca", "file.acl_present", "true", "/usr/bin", "filesystem", domain.Observed, now),
			},
		},
		{
			name: "unsupported_acl_tag",
			file: domain.File{
				ID: "f-utag", Path: "/usr/bin", Device: 1, Inode: 13, Mode: 0o040755, UID: 0, GID: 0, ACL: domain.Observed,
				ACLEntries: []domain.ACLEntry{{Tag: "nfs4_allow", ID: 1000, Perms: 0o5}},
			},
			obs: []domain.Observation{domain.Fact("f-utag", "file.metadata", "mode=040755 uid=0 gid=0 inode=13 device=1", "/usr/bin", "filesystem", domain.Observed, now)},
		},
		{
			name: "extended_acl_missing_mask",
			file: domain.File{
				ID: "f-nomask", Path: "/usr/bin", Device: 1, Inode: 14, Mode: 0o040755, UID: 0, GID: 0, ACL: domain.Observed,
				ACLEntries: []domain.ACLEntry{{Tag: "user", ID: 1000, Perms: 0o5}},
			},
			obs: []domain.Observation{domain.Fact("f-nomask", "file.metadata", "mode=040755 uid=0 gid=0 inode=14 device=1", "/usr/bin", "filesystem", domain.Observed, now)},
		},
	}
	for _, tc := range fsNegCases {
		s := &domain.Snapshot{
			Host:         domain.Host{ID: "h-fsneg"},
			Platform:     &domain.PlatformInfo{Environment: "native"},
			Files:        []domain.File{tc.file},
			Observations: tc.obs,
			Coverage:     []domain.Coverage{{Collector: "filesystem", Complete: true}},
		}
		res, _, _ := Evaluate(s, Options{Baseline: "server"})
		for _, r := range res {
			if r.ID == "LASA-FS-004" && r.Status != domain.ControlUnknown {
				t.Fatalf("case %s: LASA-FS-004 MUST return UNKNOWN (never PASS), got %+v", tc.name, r)
			}
		}
	}

	// 14. Truncation beyond 64 items MUST NOT hide an UNKNOWN resource #65 from aggregate LASA-FS-005!
	var unkTruncFiles []domain.File
	var unkTruncObs []domain.Observation
	for i := 0; i < 64; i++ {
		fid := fmt.Sprintf("f-uok-%d", i)
		unkTruncFiles = append(unkTruncFiles, domain.File{
			ID: fid, Path: fmt.Sprintf("/usr/bin/ok-%d", i), Device: 1, Inode: uint64(700 + i), Capabilities: "cap_net_bind_service=ep",
		})
		unkTruncObs = append(unkTruncObs, domain.Fact(fid, "file.capability", "cap_net_bind_service=ep", "/usr/bin", "filesystem", domain.Observed, now))
	}
	unkTruncFiles = append(unkTruncFiles, domain.File{
		ID: "f-unk-65", Path: "/usr/bin/unobserved", Device: 1, Inode: 888, Capabilities: "cap_net_bind_service=ep",
	})
	// Missing file.capability observation for #65 -> resource #65 is UNKNOWN!
	sUnkTrunc := &domain.Snapshot{
		Host:         domain.Host{ID: "h-utrunc"},
		Platform:     &domain.PlatformInfo{Environment: "native"},
		Files:        unkTruncFiles,
		Observations: unkTruncObs,
		Coverage:     []domain.Coverage{{Collector: "filesystem", Complete: true}},
	}
	resUnkTrunc, _, _ := Evaluate(sUnkTrunc, Options{Baseline: "server"})
	for _, r := range resUnkTrunc {
		if r.ID == "LASA-FS-005" && r.Status != domain.ControlUnknown {
			t.Fatalf("resource #65 UNKNOWN beyond 64-item display cap MUST make aggregate LASA-FS-005 UNKNOWN, got %+v", r)
		}
	}
}
