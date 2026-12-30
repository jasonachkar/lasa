//go:build linux || darwin

package graph

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestTypedTrustGraphTracePathsCycleSafeAndBounded(t *testing.T) {
	g := New()
	g.AddNode(domain.Node{ID: "proc:1", Kind: "process", Label: "nginx"})
	g.AddNode(domain.Node{ID: "sock:80", Kind: "socket", Label: "0.0.0.0:80"})
	g.AddNode(domain.Node{ID: "fw:inet", Kind: "firewall", Label: "nftables"})
	obs := map[string]bool{"ev1": true, "ev2": true, "ev3": true}

	if err := g.AddEdge(domain.Edge{From: "proc:1", To: "sock:80", Type: EdgeListensOn, Evidence: []string{"ev1"}}, obs); err != nil {
		t.Fatal(err)
	}
	if err := g.AddEdge(domain.Edge{From: "sock:80", To: "fw:inet", Type: EdgeProtectedBy, Evidence: []string{"ev2"}}, obs); err != nil {
		t.Fatal(err)
	}
	// Introduce cycle back to proc:1; TracePaths must remain cycle-free!
	if err := g.AddEdge(domain.Edge{From: "fw:inet", To: "proc:1", Type: EdgeRestrictedBy, Evidence: []string{"ev3"}}, obs); err != nil {
		t.Fatal(err)
	}

	paths := g.TracePaths("proc:1", 4, 16)
	if len(paths) != 2 {
		t.Fatalf("expected 2 cycle-free paths (len 1 and len 2), got %d: %+v", len(paths), paths)
	}
	if len(paths[1].Nodes) != 3 || paths[1].Nodes[2] != "fw:inet" || len(paths[1].Evidence) != 2 {
		t.Fatalf("unexpected 2-hop trust path: %+v", paths[1])
	}
}

func TestBuildProducesAuthzTrustEdgesOnlyWithCompleteEvidence(t *testing.T) {
	now := time.Now().UTC()
	hostID := "host-1"
	pID := "proc-app"
	dirRoot := domain.File{ID: "f-root", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}
	dirEtc := domain.File{ID: "f-etc", Path: "/etc", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}
	writableSudo := domain.File{ID: "f-sudo", Path: "/etc/sudoers", Mode: 0o100666, UID: 0, GID: 0, Kind: "sudoers", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}
	// Orphan file whose parent directory /secret was NOT collected: must NEVER yield confirmed canWrite!
	orphanFile := domain.File{ID: "f-orphan", Path: "/secret/sudoers", Mode: 0o100666, UID: 0, GID: 0, Kind: "sudoers", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}

	snap := &domain.Snapshot{
		Host:      domain.Host{ID: hostID, UserNamespace: "user:[4026531837]"},
		Completed: now,
		Processes: []domain.Process{
			{
				ID: pID, StableID: "s-app", PID: 100, Name: "app", Executable: "/usr/bin/app",
				Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, GID: [4]uint32{1000, 1000, 1000, 1000}},
				Namespaces: map[string]string{"user": "user:[4026531837]", "pid": "pid:[4026531836]", "mnt": "mnt:[4026531840]"},
				Seccomp:    2,
			},
		},
		Files: []domain.File{dirRoot, dirEtc, writableSudo, orphanFile},
		Observations: []domain.Observation{
			domain.Fact(pID, "identity.euid", "1000", "/proc/100/status", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.user", "user:[4026531837]", "/proc/100/ns/user", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.pid", "pid:[4026531836]", "/proc/100/ns/pid", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.mnt", "mnt:[4026531840]", "/proc/100/ns/mnt", "process", domain.Observed, now),
			domain.Fact(pID, "isolation.seccomp", "2", "/proc/100/status", "process", domain.Observed, now),
			domain.Fact(dirRoot.ID, "file.metadata", "mode=0755", "/", "filesystem", domain.Observed, now),
			domain.Fact(dirEtc.ID, "file.metadata", "mode=0755", "/etc", "filesystem", domain.Observed, now),
			domain.Fact(writableSudo.ID, "file.metadata", "mode=0666", "/etc/sudoers", "filesystem", domain.Observed, now),
			domain.Fact(orphanFile.ID, "file.metadata", "mode=0666", "/secret/sudoers", "filesystem", domain.Observed, now),
		},
	}

	if _, err := Build(snap); err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	hasCanWriteSudo := false
	hasCanWriteOrphan := false
	hasConfinedBy := false
	hasOwnedBy := false
	for _, e := range snap.Graph.Edges {
		if e.From == pID && e.To == writableSudo.ID && e.Type == EdgeCanWrite {
			hasCanWriteSudo = true
			if e.Derivation != DerivationDerived {
				t.Errorf("expected derived derivation for fully evidenced canWrite, got %q", e.Derivation)
			}
		}
		if e.From == pID && e.To == orphanFile.ID && e.Type == EdgeCanWrite {
			hasCanWriteOrphan = true
		}
		if e.From == pID && e.Type == EdgeConfinedBy {
			hasConfinedBy = true
		}
		if e.From == writableSudo.ID && e.Type == EdgeOwnedBy {
			hasOwnedBy = true
		}
	}
	if !hasCanWriteSudo {
		t.Error("expected production Build() to emit evidence-backed canWrite edge to /etc/sudoers")
	}
	if hasCanWriteOrphan {
		t.Error("CRITICAL: Build() emitted canWrite edge to /secret/sudoers despite missing /secret ancestor!")
	}
	if !hasConfinedBy {
		t.Error("expected confinedBy edge for seccomp-protected process")
	}
	if !hasOwnedBy {
		t.Error("expected ownedBy edge on file with metadata")
	}
}

func TestGraphDenseStressAndCancellation(t *testing.T) {
	g := New()
	obs := map[string]bool{"ev": true}
	const nNodes = 500
	for i := 0; i < nNodes; i++ {
		g.AddNode(domain.Node{ID: fmt.Sprintf("n%d", i), Kind: "process", Label: "p"})
	}
	for i := 0; i < nNodes; i++ {
		for j := 1; j <= 8; j++ {
			to := (i + j) % nNodes
			if err := g.AddEdge(domain.Edge{From: fmt.Sprintf("n%d", i), To: fmt.Sprintf("n%d", to), Type: EdgeDependsOn, Evidence: []string{"ev"}}, obs); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Duplicate edge must be deduplicated cleanly
	before := g.edges
	if err := g.AddEdge(domain.Edge{From: "n0", To: "n1", Type: EdgeDependsOn, Evidence: []string{"ev"}}, obs); err != nil {
		t.Fatal(err)
	}
	if g.edges != before {
		t.Fatalf("duplicate edge was not deduplicated: %d -> %d", before, g.edges)
	}

	res := g.TracePathsContext(context.Background(), "n0", 6, 100)
	if len(res.Paths) != 100 || !res.Truncated {
		t.Fatalf("expected 100 bounded paths with Truncated=true on dense graph, got len=%d truncated=%v", len(res.Paths), res.Truncated)
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cRes := g.TracePathsContext(cancelledCtx, "n0", 6, 100)
	if !cRes.Cancelled || !cRes.Truncated {
		t.Fatalf("expected Cancelled=true and Truncated=true on cancelled context, got %+v", cRes)
	}
}

func TestGraphEnforcingMACConditionalEdgesAndMountNamespaceIsolation(t *testing.T) {
	now := time.Now().UTC()
	hostID := "host-mac"
	pID := "proc-1"
	dirRoot1 := domain.File{ID: "r1", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", MountNamespace: "mnt:[1]", ACL: domain.NotObserved}
	dirOpt1 := domain.File{ID: "o1", Path: "/opt", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", MountNamespace: "mnt:[1]", ACL: domain.NotObserved}
	fSameNS := domain.File{ID: "f1", Path: "/opt/app.conf", Mode: 0o100666, UID: 0, GID: 0, Kind: "service_config", MountNamespace: "mnt:[1]", ACL: domain.NotObserved}
	fOtherNS := domain.File{ID: "f2", Path: "/opt/app.conf", Mode: 0o100666, UID: 0, GID: 0, Kind: "service_config", MountNamespace: "mnt:[2]", ACL: domain.NotObserved}

	macObs := domain.Fact(hostID, "mac.selinux_mode", "enforcing", "/sys/fs/selinux/enforce", "mac", domain.Observed, now)
	snap := &domain.Snapshot{
		Host:      domain.Host{ID: hostID, UserNamespace: "user:[4026531837]"},
		Completed: now,
		Processes: []domain.Process{
			{
				ID: pID, StableID: "s-1", PID: 10, Name: "app", Executable: "/usr/bin/app",
				Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, GID: [4]uint32{1000, 1000, 1000, 1000}},
				Namespaces: map[string]string{"user": "user:[4026531837]", "mnt": "mnt:[1]"},
			},
		},
		Files: []domain.File{dirRoot1, dirOpt1, fSameNS, fOtherNS},
		Observations: []domain.Observation{
			macObs,
			domain.Fact(pID, "identity.euid", "1000", "/proc/10/status", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.user", "user:[4026531837]", "/proc/10/ns/user", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.mnt", "mnt:[1]", "/proc/10/ns/mnt", "process", domain.Observed, now),
			domain.Fact(dirRoot1.ID, "file.metadata", "mode=0755", "/", "filesystem", domain.Observed, now),
			domain.Fact(dirOpt1.ID, "file.metadata", "mode=0755", "/opt", "filesystem", domain.Observed, now),
			domain.Fact(fSameNS.ID, "file.metadata", "mode=0666", "/opt/app.conf", "filesystem", domain.Observed, now),
			domain.Fact(fOtherNS.ID, "file.metadata", "mode=0666", "/opt/app.conf", "filesystem", domain.Observed, now),
		},
	}

	if _, err := Build(snap); err != nil {
		t.Fatalf("Build: %v", err)
	}
	foundSameCond := false
	foundOther := false
	for _, e := range snap.Graph.Edges {
		if e.From == pID && e.To == fSameNS.ID && e.Type == EdgeCanWrite {
			if e.Derivation != DerivationConditional {
				t.Errorf("enforcing SELinux must mark canWrite edge Conditional, got %q", e.Derivation)
			}
			// Must include ancestor & MAC evidence IDs (more than just euid + target)!
			if len(e.Evidence) < 4 {
				t.Errorf("expected full prerequisite evidence (euid+target+ancestors+MAC), got %v", e.Evidence)
			}
			foundSameCond = true
		}
		if e.From == pID && e.To == fOtherNS.ID && e.Type == EdgeCanWrite {
			foundOther = true
		}
	}
	if !foundSameCond {
		t.Error("expected Conditional canWrite edge in matching mount namespace under enforcing SELinux")
	}
	if foundOther {
		t.Error("CRITICAL: cross-mount-namespace canWrite edge emitted across mnt:[1] -> mnt:[2]!")
	}
}

func TestBuildAuthzFileMetaMountPrefixNormalization(t *testing.T) {
	mounts := []domain.Mount{
		{Target: "", Options: []string{"noexec"}},
		{Target: "/", Options: []string{"rw"}},
		{Target: "/var/tmp/", Options: []string{"ro", "noexec"}},
	}

	// Unnormalized file path //var/tmp/x should match normalized /var/tmp/ mount.
	m1 := buildAuthzFileMeta(domain.File{Path: "//var/tmp/x"}, mounts)
	if m1.Mount == nil || !m1.Mount.ReadOnly || !m1.Mount.NoExec {
		t.Fatalf("expected //var/tmp/x to match /var/tmp/ (ro,noexec), got %+v", m1.Mount)
	}

	// Sibling prefix /var/tmp2/x must match "/" instead of "/var/tmp/".
	m2 := buildAuthzFileMeta(domain.File{Path: "/var/tmp2/x"}, mounts)
	if m2.Mount == nil || m2.Mount.Target != "/" || m2.Mount.ReadOnly || m2.Mount.NoExec {
		t.Fatalf("expected /var/tmp2/x to match /, got %+v", m2.Mount)
	}
}
