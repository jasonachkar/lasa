package assessment

import (
	"testing"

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

func TestContainerControlSemanticsAndAggregateResourceConsistency(t *testing.T) {
	baseSnap := func(procs []domain.Process, env string, procComplete bool) *domain.Snapshot {
		return &domain.Snapshot{
			Host:      domain.Host{ID: "ctr-1"},
			Platform:  &domain.PlatformInfo{Environment: env},
			Processes: procs,
			Coverage:  []domain.Coverage{{Collector: "process", Complete: procComplete}},
		}
	}

	// 1. Non-root process (UID 1000) WITH CAP_SYS_ADMIN -> LASA-CTR-001 FAIL, LASA-CTR-003 PASS!
	s1 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "worker",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Capabilities: map[string]uint64{"CapEff": 1 << 21},
		Seccomp:      2, NoNewPrivs: 1,
	}}, "container", true)
	c1 := evalContainerControl(s1, "LASA-CTR-001")
	c3 := evalContainerControl(s1, "LASA-CTR-003")
	if c1.Status != domain.ControlFail || len(c1.ResourceOutcomes) != 1 || c1.ResourceOutcomes[0].Status != domain.ControlFail {
		t.Fatalf("non-root with CAP_SYS_ADMIN must FAIL LASA-CTR-001 at aggregate & resource level, got %+v", c1)
	}
	if c3.Status != domain.ControlPass || len(c3.ResourceOutcomes) != 1 || c3.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("non-root PID 1 must PASS LASA-CTR-003 at aggregate & resource level, got %+v", c3)
	}

	// 2. UID 0 process WITHOUT excessive caps -> LASA-CTR-001 PASS, LASA-CTR-003 FAIL!
	s2 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{0, 0, 0, 0}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 1,
	}}, "container", true)
	if r := evalContainerControl(s2, "LASA-CTR-001"); r.Status != domain.ControlPass || r.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("UID 0 without excessive caps must PASS LASA-CTR-001, got %+v", r)
	}
	if r := evalContainerControl(s2, "LASA-CTR-003"); r.Status != domain.ControlFail || r.ResourceOutcomes[0].Status != domain.ControlFail {
		t.Fatalf("UID 0 without userns remapping must FAIL LASA-CTR-003, got %+v", r)
	}

	// 3. Rootless workload with UID mapping (0 -> 100000) -> LASA-CTR-003 PASS!
	s3 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{0, 0, 0, 0}, UIDMap: "0 100000 65536\n"},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 1,
	}}, "container", true)
	if r := evalContainerControl(s3, "LASA-CTR-003"); r.Status != domain.ControlPass || r.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("UID 0 remapped to 100000 via UIDMap must PASS LASA-CTR-003, got %+v", r)
	}

	// 4. Seccomp enabled (2) but NoNewPrivs disabled (0) -> LASA-CTR-002 FAIL!
	s4 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 0,
	}}, "container", true)
	if r := evalContainerControl(s4, "LASA-CTR-002"); r.Status != domain.ControlFail || r.ResourceOutcomes[0].Status != domain.ControlFail {
		t.Fatalf("seccomp=2 with NoNewPrivs=0 must FAIL LASA-CTR-002, got %+v", r)
	}

	// 5. NoNewPrivs enabled (1) but seccomp disabled (0) -> LASA-CTR-002 FAIL!
	s5 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      0, NoNewPrivs: 1,
	}}, "container", true)
	if r := evalContainerControl(s5, "LASA-CTR-002"); r.Status != domain.ControlFail || r.ResourceOutcomes[0].Status != domain.ControlFail {
		t.Fatalf("NoNewPrivs=1 with seccomp=0 must FAIL LASA-CTR-002, got %+v", r)
	}

	// 6. Missing capability metadata (nil map) -> LASA-CTR-001 UNKNOWN (NEVER PASS!)
	s6 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "app",
		Identity: domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Seccomp:  2, NoNewPrivs: 1,
	}}, "container", true)
	if r := evalContainerControl(s6, "LASA-CTR-001"); r.Status != domain.ControlUnknown || r.ResourceOutcomes[0].Status != domain.ControlUnknown {
		t.Fatalf("missing capability map must return UNKNOWN for LASA-CTR-001, got %+v", r)
	}

	// 7. Missing PID 1 -> LASA-CTR-002 & LASA-CTR-003 UNKNOWN (NEVER PASS!)
	s7 := baseSnap([]domain.Process{{
		ID: "p42", PID: 42, Name: "helper",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 1,
	}}, "container", true)
	if r := evalContainerControl(s7, "LASA-CTR-002"); r.Status != domain.ControlUnknown {
		t.Fatalf("missing PID 1 must return UNKNOWN for LASA-CTR-002, got %+v", r)
	}
	if r := evalContainerControl(s7, "LASA-CTR-003"); r.Status != domain.ControlUnknown {
		t.Fatalf("missing PID 1 must return UNKNOWN for LASA-CTR-003, got %+v", r)
	}

	// 8. Incomplete process enumeration -> LASA-CTR-001/002/003 UNKNOWN (NEVER PASS!)
	s8 := baseSnap([]domain.Process{{
		ID: "p1", PID: 1, Name: "app",
		Identity:     domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}},
		Capabilities: map[string]uint64{"CapEff": 0},
		Seccomp:      2, NoNewPrivs: 1,
	}}, "container", false)
	for _, id := range []string{"LASA-CTR-001", "LASA-CTR-002", "LASA-CTR-003"} {
		if r := evalContainerControl(s8, id); r.Status != domain.ControlUnknown {
			t.Errorf("incomplete process enumeration must return UNKNOWN for %s, got %+v", id, r)
		}
	}

	// 9. FS-004 unknown ACL presence must prevent BOTH resource PASS and aggregate PASS!
	sFS := &domain.Snapshot{
		Host:     domain.Host{ID: "h-fs"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files: []domain.File{
			{ID: "f1", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.Unknown},
		},
	}
	resFS, _, _ := Evaluate(sFS, Options{Baseline: "server"})
	for _, r := range resFS {
		if r.ID == "LASA-FS-004" {
			if r.Status != domain.ControlUnknown || len(r.ResourceOutcomes) != 1 || r.ResourceOutcomes[0].Status != domain.ControlUnknown {
				t.Fatalf("unknown ACL on /usr/bin must yield UNKNOWN at resource AND aggregate level, got %+v", r)
			}
		}
	}
}
