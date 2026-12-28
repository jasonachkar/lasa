package application

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestTemporalResourceAndControlDrift(t *testing.T) {
	now := time.Now().UTC()
	oldSnap := domain.Snapshot{
		ScanID:   "s1",
		Profile:  "deep",
		Complete: true,
		Host:     domain.Host{ID: "h-drift"},
		Sockets:  []domain.Socket{{ID: "sock1", Protocol: "tcp", Address: "127.0.0.1", Port: 5432}},
		Packages: []domain.Package{{Name: "openssl", Version: "3.0.10", Manager: "apt"}},
		Observations: []domain.Observation{
			domain.Fact("h-drift", "firewall.active", "true", "netlink", "firewall", domain.Observed, now),
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-KRN-001", Domain: "kernel", Status: domain.ControlFail, Assurance: domain.AssuranceKernelEnforced},
			{ID: "LASA-NET-001", Domain: "network", Status: domain.ControlPass, Assurance: domain.AssuranceKernelEnforced},
			{ID: "LASA-SSH-001", Domain: "ssh", Status: domain.ControlPass, Assurance: domain.AssuranceCrossValidated},
		},
		Assessment: &domain.BaselineAssessment{Baseline: "general"},
	}
	newSnap := domain.Snapshot{
		ScanID:   "s2",
		Profile:  "deep",
		Complete: true,
		Host:     domain.Host{ID: "h-drift"},
		Sockets: []domain.Socket{
			{ID: "sock1", Protocol: "tcp", Address: "127.0.0.1", Port: 5432},
			{ID: "sock2", Protocol: "tcp", Address: "0.0.0.0", Port: 8080},
		},
		Packages: []domain.Package{
			{Name: "openssl", Version: "3.0.13", Manager: "apt"},
			{Name: "curl", Version: "8.5.0", Manager: "apt"},
		},
		Processes: []domain.Process{
			{ID: "p1", Executable: "/usr/sbin/newdaemon", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
		},
		Observations: []domain.Observation{
			domain.Fact("h-drift", "firewall.active", "false", "netlink", "firewall", domain.Observed, now),
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-KRN-001", Domain: "kernel", Status: domain.ControlPass, Assurance: domain.AssuranceKernelEnforced},
			{ID: "LASA-NET-001", Domain: "network", Status: domain.ControlUnknown, Assurance: domain.AssuranceNone},
			{ID: "LASA-SSH-001", Domain: "ssh", Status: domain.ControlPass, Assurance: domain.AssuranceDeclaredConfig},
		},
		Assessment: &domain.BaselineAssessment{Baseline: "hardened"},
	}

	diff, err := Diff(oldSnap, newSnap)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if diff.ControlDrift == nil || len(diff.ControlDrift.Improved) != 0 || len(diff.ControlDrift.LostVisibility) != 2 {
		t.Fatal("changed baseline and missing evidence presented as an improvement")
	}
	rd := diff.ResourceDrift
	// Keep the positive assertion on an independent, comparable scan.
	newSnap.Assessment.Baseline = oldSnap.Assessment.Baseline
	newSnap.Coverage = []domain.Coverage{{Collector: "kernel", Complete: true}}
	newSnap.Observations = append(newSnap.Observations, domain.Fact("h-drift", "kernel.setting", "1", "fixture", "kernel", domain.Observed, now))
	newSnap.ControlResults[0].Evidence = []string{newSnap.Observations[1].ID}
	oldSnap.Observations = append(oldSnap.Observations, domain.Fact("h-drift", "kernel.setting", "0", "fixture", "kernel", domain.Observed, now.Add(-time.Hour)))
	oldSnap.ControlResults[0].Evidence = []string{oldSnap.Observations[1].ID}
	oldSnap.Coverage = []domain.Coverage{{Collector: "kernel", Complete: true}}
	diff, err = Diff(oldSnap, newSnap)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ControlDrift == nil || len(diff.ControlDrift.Improved) != 1 || len(diff.ControlDrift.LostVisibility) != 1 {
		t.Fatalf("expected 1 improved + 1 lost_visibility control drift, got %+v", diff.ControlDrift)
	}
	if rd == nil {
		t.Fatal("expected ResourceDrift to be populated")
	}
	if len(rd.NewListeners) != 1 || rd.NewListeners[0] != "tcp://0.0.0.0:8080" {
		t.Errorf("unexpected NewListeners: %v", rd.NewListeners)
	}
	if len(rd.AddedPackages) != 1 || len(rd.ChangedPackages) != 1 {
		t.Errorf("unexpected package drift: added=%v changed=%v", rd.AddedPackages, rd.ChangedPackages)
	}
	if len(rd.NewPrivilegedProcs) != 1 {
		t.Errorf("expected 1 new privileged proc, got %v", rd.NewPrivilegedProcs)
	}
	if rd.BaselineChangedFrom != "general" || rd.BaselineChangedTo != "hardened" {
		t.Errorf("expected baseline drift general->hardened, got %s->%s", rd.BaselineChangedFrom, rd.BaselineChangedTo)
	}
	if len(rd.AssuranceDowngraded) < 1 || rd.FirewallChanged == "" {
		t.Errorf("expected assurance downgrade and firewall transition, got %+v", rd)
	}
}

func TestResourceDriftIncompleteCollectorNeverClaimsRemoval(t *testing.T) {
	oldSnap := domain.Snapshot{
		ScanID: "s1", Profile: "deep", Complete: true, Host: domain.Host{ID: "h1"},
		Sockets:  []domain.Socket{{Protocol: "tcp", Address: "0.0.0.0", Port: 80, Namespace: "net:[1]"}},
		Packages: []domain.Package{{Name: "openssl", Version: "3.0", Arch: "amd64", Manager: "apt"}},
		Coverage: []domain.Coverage{{Collector: "network", Complete: true}, {Collector: "packages", Complete: true}},
	}
	// Current scan has failed/incomplete network and packages collectors -> MUST report VisibilityLost, NEVER Removed!
	incompleteNow := domain.Snapshot{
		ScanID: "s2", Profile: "deep", Complete: false, Host: domain.Host{ID: "h1"},
		Coverage: []domain.Coverage{{Collector: "network", Complete: false}, {Collector: "packages", Complete: false}},
	}
	diff, err := Diff(oldSnap, incompleteNow)
	if err != nil {
		t.Fatal(err)
	}
	rd := diff.ResourceDrift
	if rd == nil || len(rd.RemovedListeners) != 0 || len(rd.RemovedPackages) != 0 {
		t.Fatalf("incomplete collectors must NEVER report confirmed removals: %+v", rd)
	}
	if len(rd.VisibilityLostListeners) != 1 || len(rd.VisibilityLostPackages) != 1 {
		t.Fatalf("expected 1 VisibilityLostListener and 1 VisibilityLostPackage, got %+v", rd)
	}

	// Profile change (deep -> standard) MUST report IncomparableScope!
	profileChanged := domain.Snapshot{
		ScanID: "s3", Profile: "standard", Complete: true, Host: domain.Host{ID: "h1"},
	}
	diff2, err := Diff(oldSnap, profileChanged)
	if err != nil {
		t.Fatal(err)
	}
	if diff2.ResourceDrift == nil || !diff2.ResourceDrift.IncomparableScope {
		t.Fatalf("profile change must report IncomparableScope, got %+v", diff2.ResourceDrift)
	}
}
