//go:build linux

package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// TestSystematicFalsePassPreventionAcrossAllDomains proves that permission
// denied, unknown, not-observed, parser error, stale/partial vuln DB, and
// insufficient assurance NEVER produce a false PASS across any control domain.
func TestSystematicFalsePassPreventionAcrossAllDomains(t *testing.T) {
	now := time.Now().UTC()

	scenarios := []struct {
		name string
		snap *domain.Snapshot
		opts Options
	}{
		{
			name: "permission_denied_observations",
			snap: func() *domain.Snapshot {
				s := &domain.Snapshot{
					Host:     domain.Host{ID: "h-perm"},
					Platform: &domain.PlatformInfo{Environment: "native"},
				}
				for _, key := range []string{
					"kernel.randomize_va_space", "ssh.permit_root_login", "sudo.nopasswd_all",
					"firewall.active", "mac.selinux_mode", "audit.kernel_enabled",
					"auth.pam_nullok_present", "boot.secure_boot", "storage.swap_unencrypted_count",
					"cred.unsafe_secret_file_perms", "tls.expired_certs_count", "workload.database_issues_count",
					"cloud.imdsv1_allowed", "desktop.screen_lock_enabled", "wsl.interop_enabled",
				} {
					o := domain.Fact("h-perm", key, "", "/proc/restricted", "test", domain.Unknown, now)
					o.ErrorCode = "PERMISSION_DENIED"
					o.ReasonCode = domain.ReasonPermissionDenied
					s.Observations = append(s.Observations, o)
				}
				return s
			}(),
			opts: Options{Baseline: "hardened"},
		},
		{
			name: "parser_error_and_incomplete_observations",
			snap: func() *domain.Snapshot {
				s := &domain.Snapshot{
					Host:     domain.Host{ID: "h-err"},
					Platform: &domain.PlatformInfo{Environment: "native"},
				}
				for _, key := range []string{
					"kernel.kptr_restrict", "ssh.password_auth", "sudo.requiretty",
					"firewall.default_input_policy", "pkg.count", "svc.writable_unit_files",
					"fs.tmp_missing_sticky", "elf.no_pie_count", "persist.writable_extended_hooks",
				} {
					o := domain.Fact("h-err", key, "", "/etc/corrupt", "test", domain.Unknown, now)
					o.ErrorCode = "ERROR"
					o.ReasonCode = domain.ReasonParseError
					s.Observations = append(s.Observations, o)
				}
				return s
			}(),
			opts: Options{Baseline: "server"},
		},
		{
			name: "stale_and_partial_vulndb",
			snap: &domain.Snapshot{
				Host:     domain.Host{ID: "h-stale"},
				Platform: &domain.PlatformInfo{Environment: "native"},
				Packages: []domain.Package{{Name: "openssl", Version: "3.0.0", Manager: "dpkg"}},
				VulnDB:   &domain.VulnDBStatus{Available: true, Stale: true, Partial: true, DistroCovered: true, AgeHours: 999},
				Observations: []domain.Observation{
					domain.Fact("h-stale", "pkg.count", "1", "dpkg", "packages", domain.Observed, now),
				},
			},
			opts: Options{Baseline: "server"},
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			specs := CatalogForOS(sc.snap.Host.OS)
			results, assess, _ := Evaluate(sc.snap, sc.opts)
			if len(results) != len(specs) {
				t.Fatalf("expected %d control results, got %d", len(specs), len(results))
			}
			for _, r := range results {
				if r.Status == domain.ControlPass {
					t.Errorf("[%s] FALSE PASS on %s (%s domain): actual=%q reason=%q", sc.name, r.ID, r.Domain, r.Actual, r.Reason)
				}
			}
			if assess.Verdict == domain.VerdictPass {
				t.Fatalf("[%s] verdict must never be PASS when evidence is incomplete/error/stale: %+v", sc.name, assess)
			}
		})
	}
}

func TestAssuranceRequirementDowngradesInsufficientEvidence(t *testing.T) {
	now := time.Now().UTC()
	// Declared-config observation alone (AssuranceDeclaredConfig = 1) must NOT
	// satisfy a policy requiring AssuranceKernelEnforced (4).
	obs := domain.Fact("h-assure", "ssh.permit_root_login", "no", "/etc/ssh/sshd_config", "ssh", domain.Observed, now)
	obs.Assurance = domain.AssuranceDeclaredConfig
	snap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-assure"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h-assure", "ssh.installed", "true", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
			obs,
		},
	}
	pf := &PolicyFile{
		Name:             "strict-assurance",
		Extends:          "general",
		ControlAssurance: map[string]string{"LASA-SSH-001": "kernel_enforced"},
		Require:          []string{"LASA-SSH-001"},
	}
	results, assess, _ := Evaluate(snap, Options{Policy: pf})
	var got domain.ControlResult
	for _, r := range results {
		if r.ID == "LASA-SSH-001" {
			got = r
			break
		}
	}
	if got.Status != domain.ControlUnknown {
		t.Fatalf("expected LASA-SSH-001 downgraded to UNKNOWN when assurance %s < required %s, got %s (%s)",
			got.Assurance, got.RequiredAssurance, got.Status, got.Reason)
	}
	if assess.Verdict == domain.VerdictPass {
		t.Fatalf("verdict must not be PASS when mandatory control failed assurance requirement")
	}
}

func TestResourceSpecificOutcomesNeverHideInsecurePeer(t *testing.T) {
	now := time.Now().UTC()
	snap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-res"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files: []domain.File{
			{ID: "f-ok", Path: "/usr/bin", Device: 1, Inode: 100, Mode: 0o0755, UID: 0, GID: 0, ACL: domain.NotObserved},
			{ID: "f-bad", Path: "/usr/local/bin", Device: 1, Inode: 101, Mode: 0o0777, UID: 1000, GID: 1000, ACL: domain.NotObserved},
		},
		Observations: []domain.Observation{
			domain.Fact("f-ok", "file.metadata", "mode=0755 uid=0 gid=0 inode=100 device=1", "/usr/bin", "filesystem", domain.Observed, now),
			domain.Fact("f-bad", "file.metadata", "mode=0777 uid=1000 gid=1000 inode=101 device=1", "/usr/local/bin", "filesystem", domain.Observed, now),
			domain.Fact("h-res", "fs.tmp_missing_sticky", "0", "/tmp", "filesystem", domain.Observed, now),
		},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Complete: true},
		},
	}
	results, _, _ := Evaluate(snap, Options{Baseline: "server"})
	var fs004 domain.ControlResult
	for _, r := range results {
		if r.ID == "LASA-FS-004" {
			fs004 = r
			break
		}
	}
	if fs004.Status != domain.ControlFail {
		t.Fatalf("expected LASA-FS-004 FAIL with one world-writable search dir among two, got %+v", fs004)
	}
	if len(fs004.ResourceOutcomes) != 2 {
		t.Fatalf("expected 2 resource-specific outcomes (1 PASS, 1 FAIL), got %+v", fs004.ResourceOutcomes)
	}
	passCount, failCount := 0, 0
	for _, ro := range fs004.ResourceOutcomes {
		if ro.Status == domain.ControlPass {
			passCount++
		}
		if ro.Status == domain.ControlFail {
			failCount++
		}
	}
	if passCount != 1 || failCount != 1 {
		t.Fatalf("expected 1 PASS + 1 FAIL resource outcome, got pass=%d fail=%d (%+v)", passCount, failCount, fs004.ResourceOutcomes)
	}
}

func TestNoDomainAssuranceInflationAndConjunctiveWeakestAssurance(t *testing.T) {
	now := time.Now().UTC()
	// 1. Kernel control without observation IDs MUST get AssuranceNone (never domain-based AssuranceKernelEnforced!)
	rNoEv := domain.ControlResult{ID: "LASA-KRN-001", Domain: "kernel", Status: domain.ControlPass}
	if got := deriveControlAssurance(rNoEv, map[string]domain.Observation{}); got != domain.AssuranceNone {
		t.Fatalf("expected AssuranceNone when no supporting evidence IDs exist, got %s", got)
	}

	// 2. Conjunctive evidence: strong kernel observation + weak declared-config observation -> weakest (DeclaredConfig)!
	strongObs := domain.Fact("h", "kernel.kptr_restrict", "2", "/proc/sys/kernel/kptr_restrict", "kernel", domain.Observed, now)
	weakObs := domain.Fact("h", "ssh.permit_root_login", "no", "/etc/ssh/sshd_config", "ssh", domain.Observed, now)
	byID := map[string]domain.Observation{strongObs.ID: strongObs, weakObs.ID: weakObs}
	rMixed := domain.ControlResult{
		ID: "LASA-MIX-001", Domain: "kernel", Status: domain.ControlPass,
		Evidence: []string{strongObs.ID, weakObs.ID},
	}
	if got := deriveControlAssurance(rMixed, byID); got != domain.AssuranceDeclaredConfig {
		t.Fatalf("expected weakest conjunctive assurance (declared_config), got %s", got)
	}

	// 3. Simulated evidence NEVER receives runtime/kernel assurance
	simObs := domain.Fact("h", "kernel.randomize_va_space", "2", "counterfactual-sim", "remediation", domain.Observed, now)
	if got := domain.ClassifyObservationAssurance(simObs); got != domain.AssuranceNone {
		t.Fatalf("simulated observation must yield AssuranceNone, got %s", got)
	}
}

func TestResourceEvaluationNamespaceDistinctIDsUnknownACLAndTruncation(t *testing.T) {
	now := time.Now().UTC()
	// Identical path /usr/bin in two different mount namespaces + one with uncollected ACL -> distinct IDs + UNKNOWN!
	snap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-ns"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files: []domain.File{
			{ID: "f1", Path: "/usr/bin", Device: 1, Inode: 100, Mode: 0o040755, UID: 0, GID: 0, MountNamespace: "mnt:[1]", ACL: domain.NotObserved},
			{ID: "f2", Path: "/usr/bin", Device: 2, Inode: 200, Mode: 0o040755, UID: 0, GID: 0, MountNamespace: "mnt:[2]", ACL: domain.Observed}, // uncollected ACL -> UNKNOWN!
		},
		Sockets: []domain.Socket{
			{ID: "s1", Protocol: "tcp", Address: "0.0.0.0", Port: 80, State: "LISTEN", Namespace: "net:[1]"},
		},
		Observations: []domain.Observation{
			domain.Fact("f1", "file.metadata", "mode=0755 uid=0 gid=0 inode=100 device=1", "/usr/bin", "filesystem", domain.Observed, now),
			domain.Fact("f2", "file.metadata", "mode=0755 uid=0 gid=0 inode=200 device=2", "/usr/bin", "filesystem", domain.Observed, now),
			domain.Fact("h-ns", "firewall.active", "true", "netlink:nftables", "firewall", domain.Observed, now),
		},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Complete: true},
		},
	}
	results, _, _ := Evaluate(snap, Options{Baseline: "server"})
	byID := map[string]domain.ControlResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	fs004 := byID["LASA-FS-004"]
	if len(fs004.ResourceOutcomes) != 2 {
		t.Fatalf("expected 2 resource outcomes for /usr/bin in 2 mount namespaces, got %+v", fs004.ResourceOutcomes)
	}
	if fs004.ResourceOutcomes[0].ResourceID == fs004.ResourceOutcomes[1].ResourceID {
		t.Fatal("identical paths in different mount namespaces must have distinct ResourceIDs")
	}
	if fs004.ResourceOutcomes[0].Status != domain.ControlPass || fs004.ResourceOutcomes[1].Status != domain.ControlUnknown {
		t.Fatalf("expected mnt:[1]=PASS and mnt:[2](uncollected ACL)=UNKNOWN, got %+v", fs004.ResourceOutcomes)
	}
	// Aggregate control LASA-NET-001 must NOT fabricate per-socket PASS outcomes!
	if len(byID["LASA-NET-001"].ResourceOutcomes) != 0 {
		t.Fatalf("aggregate control LASA-NET-001 must not fabricate resource outcomes, got %+v", byID["LASA-NET-001"].ResourceOutcomes)
	}

	// Truncation accounting when >64 container processes exist
	bigCtr := &domain.Snapshot{
		Host:     domain.Host{ID: "c-big"},
		Platform: &domain.PlatformInfo{Environment: "container"},
	}
	for i := 0; i < 80; i++ {
		bigCtr.Processes = append(bigCtr.Processes, domain.Process{
			ID: "p", PID: i + 1, StartTime: uint64(i + 10), Name: "worker",
			Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
			Namespaces: map[string]string{"pid": "pid:[1]"},
		})
	}
	ctrRes, _, _ := Evaluate(bigCtr, Options{Baseline: "container"})
	for _, r := range ctrRes {
		if r.ID == "LASA-CTR-001" {
			if r.ResourceCoverage == nil || !r.ResourceCoverage.Truncated || r.ResourceCoverage.Omitted != 16 || r.ResourceCoverage.Evaluated != 64 {
				t.Fatalf("expected explicit truncation metadata (evaluated=64 omitted=16), got %+v", r.ResourceCoverage)
			}
		}
	}
}
