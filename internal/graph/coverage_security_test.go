//go:build linux

package graph

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/authz"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestGraphIndexEdgeValidationWalkAndTrace(t *testing.T) {
	g := New()
	g.AddNode(domain.Node{ID: "a", Kind: "process"})
	g.AddNode(domain.Node{ID: "b", Kind: "file"})
	g.AddNode(domain.Node{ID: "c", Kind: "file"})

	obs := map[string]bool{"ev1": true}
	if err := g.AddEdge(domain.Edge{From: "a", To: "b", Type: EdgeCanRead}, obs); err == nil {
		t.Fatalf("missing provenance must fail")
	}
	if err := g.AddEdge(domain.Edge{From: "missing", To: "b", Type: EdgeCanRead, Evidence: []string{"ev1"}}, obs); err == nil {
		t.Fatalf("unknown source must fail")
	}
	if err := g.AddEdge(domain.Edge{From: "a", To: "missing", Type: EdgeCanRead, Evidence: []string{"ev1"}}, obs); err == nil {
		t.Fatalf("unknown target must fail")
	}
	if err := g.AddEdge(domain.Edge{From: "a", To: "b", Type: EdgeCanRead, Evidence: []string{"bad"}}, obs); err == nil {
		t.Fatalf("unknown evidence must fail")
	}
	if err := g.AddEdge(domain.Edge{From: "a", To: "b", Type: EdgeCanRead, Evidence: []string{"ev1"}}, obs); err != nil {
		t.Fatalf("valid edge failed: %v", err)
	}
	// Duplicate edge is deterministically ignored.
	if err := g.AddEdge(domain.Edge{From: "a", To: "b", Type: EdgeCanRead, Evidence: []string{"ev1"}}, obs); err != nil {
		t.Fatalf("duplicate edge should succeed silently: %v", err)
	}
	if err := g.AddEdge(domain.Edge{From: "b", To: "c", Type: EdgeCanWrite, Derivation: DerivationConditional, Evidence: []string{"ev1"}}, obs); err != nil {
		t.Fatalf("second edge failed: %v", err)
	}
	if err := g.AddEdge(domain.Edge{From: "c", To: "a", Type: EdgeDependsOn, Evidence: []string{"ev1"}}, obs); err != nil {
		t.Fatalf("cycle edge failed: %v", err)
	}

	// Walk edge cases
	if got := g.Walk("a", 2, 0); got != nil {
		t.Fatalf("zero budget should return nil")
	}
	if got := g.Walk("missing", 2, 10); len(got) != 0 {
		t.Fatalf("missing start should return empty, got %v", got)
	}
	if got := g.Walk("a", 0, 10); len(got) != 1 || got[0] != "a" {
		t.Fatalf("depth 0 walk = %v", got)
	}
	if got := g.Walk("a", 5, 10); len(got) != 3 {
		t.Fatalf("cycle walk = %v", got)
	}

	// TracePathsContext edge cases: invalid args, unknown node, depth truncation, maxPaths truncation, cancelled ctx.
	if res := g.TracePathsContext(context.Background(), "a", 0, 10); len(res.Paths) != 0 {
		t.Fatalf("maxDepth=0 should return empty")
	}
	if res := g.TracePathsContext(context.Background(), "missing", 3, 10); len(res.Paths) != 0 {
		t.Fatalf("missing node should return empty")
	}
	if res := g.TracePathsContext(context.Background(), "a", 1, 10); !res.Truncated || len(res.Paths) != 1 {
		t.Fatalf("depth=1 should truncate: %+v", res)
	}
	if res := g.TracePathsContext(context.Background(), "a", 5, 1); !res.Truncated || len(res.Paths) != 1 {
		t.Fatalf("maxPaths=1 should truncate: %+v", res)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := g.TracePathsContext(ctx, "a", 5, 10); !res.Cancelled || !res.Truncated {
		t.Fatalf("cancelled ctx should mark Cancelled & Truncated: %+v", res)
	}
}

func TestBuildContextFullSecurityGraphAndAuthzHelpers(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	hostID := domain.Hash("host", "node1")
	rootDirID := domain.Hash("file", "/")
	etcDirID := domain.Hash("file", "/etc")
	sudoersID := domain.Hash("file", "/etc/sudoers")
	binID := domain.Hash("file", "/usr/bin/app")
	usrDirID := domain.Hash("file", "/usr")
	usrBinDirID := domain.Hash("file", "/usr/bin")
	proc1ID := domain.Hash("proc", "100")
	proc2ID := domain.Hash("proc", "101")
	sockTCPID := domain.Hash("sock", "tcp:22")
	sockUnixID := domain.Hash("sock", "unix:/run/app.sock")
	mountHostEtcID := domain.Hash("mnt", "/host/etc")
	mountRootID := domain.Hash("mnt", "/")
	ctID := domain.Hash("ct", "c1")

	obs := []domain.Observation{
		domain.Fact(hostID, "mac.apparmor_enabled", "1", "sysfs", "mac", domain.Observed, now),
		domain.Fact(hostID, "pkg.count", "1", "dpkg", "packages", domain.Observed, now),
		domain.Fact(rootDirID, "file.metadata", "0755", "stat", "fs", domain.Observed, now),
		domain.Fact(etcDirID, "file.metadata", "0777", "stat", "fs", domain.Observed, now),
		domain.Fact(sudoersID, "file.metadata", "0666", "stat", "fs", domain.Observed, now),
		domain.Fact(usrDirID, "file.metadata", "0755", "stat", "fs", domain.Observed, now),
		domain.Fact(usrBinDirID, "file.metadata", "0755", "stat", "fs", domain.Observed, now),
		domain.Fact(binID, "file.metadata", "0755", "stat", "fs", domain.Observed, now),
		domain.Fact(mountRootID, "mount.options", "rw,nosuid,nodev,noexec,idmapped", "mountinfo", "mounts", domain.Observed, now),
		domain.Fact(mountHostEtcID, "mount.options", "ro", "mountinfo", "mounts", domain.Observed, now),
		domain.Fact(proc1ID, "identity.euid", "0", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "process.identity", "100", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "namespace.user", "user:[1]", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "namespace.mnt", "mnt:[1]", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "namespace.pid", "pid:[4026531836]", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "process.executable_inode", "1:42", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "capability.mask", "0x2", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "isolation.seccomp", "2", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "isolation.no_new_privs", "1", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "privilege.host_root", "true", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "container.hint", "docker", "proc", "process", domain.Observed, now),
		domain.Fact(proc1ID, "descriptor.complete", "true", "proc", "process", domain.Observed, now),
		domain.Fact(proc2ID, "identity.euid", "1000", "proc", "process", domain.Observed, now),
		domain.Fact(proc2ID, "namespace.user", "user:[1]", "proc", "process", domain.Observed, now),
		domain.Fact(proc2ID, "namespace.mnt", "mnt:[1]", "proc", "process", domain.Observed, now),
		domain.Fact(proc2ID, "namespace.pid", "pid:[4026531836]", "proc", "process", domain.Observed, now),
		domain.Fact(proc2ID, "descriptor.complete", "true", "proc", "process", domain.Observed, now),
		domain.Fact(sockTCPID, "socket.endpoint", "0.0.0.0:22", "proc", "network", domain.Observed, now),
		domain.Fact(sockUnixID, "socket.endpoint", "/run/app.sock", "proc", "network", domain.Observed, now),
	}

	s := &domain.Snapshot{
		Completed:    now,
		Host:         domain.Host{ID: hostID, UserNamespace: "user:[1]"},
		Coverage:     []domain.Coverage{{Collector: "network", Complete: true}},
		Observations: obs,
		Mounts: []domain.Mount{
			{ID: mountRootID, Target: "/", Source: "/dev/sda1", Namespace: "mnt:[1]", Filesystem: "ext4", Options: []string{"rw", "nosuid", "nodev"}},
			{ID: mountHostEtcID, Target: "/host/etc", Source: "/etc", Namespace: "mnt:[1]", Filesystem: "ext4", Options: []string{"ro"}},
		},
		Interfaces: []domain.Interface{{ID: domain.Hash("if", "eth0"), Name: "eth0"}},
		Controls:   []domain.KernelControl{{ID: domain.Hash("ctrl", "apparmor"), Name: "apparmor"}},
		Containers: []domain.Container{{ID: ctID, Process: proc1ID, Hint: "docker"}},
		Services:   []domain.Service{{ID: domain.Hash("svc", "sshd"), Name: "sshd.service"}},
		Packages:   []domain.Package{{Manager: "dpkg", Name: "openssl", Version: "3.0.1"}},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-0001", Package: "openssl", Severity: "high"},
		},
		Files: []domain.File{
			{ID: rootDirID, Path: "/", Kind: "directory", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved, MountNamespace: "mnt:[1]"},
			{ID: etcDirID, Path: "/etc", Kind: "directory", Mode: 0o040777, UID: 0, GID: 0, ACL: domain.NotObserved, MountNamespace: "mnt:[1]"},
			{
				ID: sudoersID, Path: "/etc/sudoers", Kind: "sudoers", Mode: 0o100666, UID: 0, GID: 0,
				ACL: domain.Observed, ACLEntries: []domain.ACLEntry{{Tag: "user", ID: 1000, Perms: 0o6}, {Tag: "mask", Perms: 0o6}},
				MountNamespace: "mnt:[1]",
			},
			{ID: usrDirID, Path: "/usr", Kind: "directory", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved, MountNamespace: "mnt:[1]"},
			{ID: usrBinDirID, Path: "/usr/bin", Kind: "directory", Mode: 0o040755, UID: 0, GID: 0, ACL: domain.NotObserved, MountNamespace: "mnt:[1]"},
			{ID: binID, Path: "/usr/bin/app", Kind: "executable", Mode: 0o100755, UID: 0, GID: 0, Inode: 42, Device: 1, ACL: domain.NotObserved, MountNamespace: "mnt:[1]"},
		},
		Sockets: []domain.Socket{
			{ID: sockTCPID, Protocol: "tcp", Address: "0.0.0.0", Port: 22, State: "listening", Exposure: domain.Potential, Owners: []string{proc1ID}},
			{ID: sockUnixID, Protocol: "unix", Address: "/run/app.sock", Owners: []string{proc1ID}},
		},
		Processes: []domain.Process{
			{
				ID:               proc1ID,
				StableID:         "proc:100",
				PID:              100,
				Name:             "app",
				Executable:       "/usr/bin/app",
				ExecutableInode:  42,
				ExecutableDevice: 1,
				Seccomp:          2,
				NoNewPrivs:       1,
				FDComplete:       true,
				Identity: domain.Credentials{
					UID:    [4]uint32{0, 0, 0, 0},
					GID:    [4]uint32{0, 0, 0, 0},
					Groups: []uint32{0, 27},
					UIDMap: "0 0 4294967295\n",
					GIDMap: "0 0 4294967295\n",
				},
				Capabilities: map[string]uint64{"CapEff": 1 << authz.CapDACOverride, "CapPrm": 1 << authz.CapDACOverride, "CapBnd": 1 << authz.CapDACOverride},
				Namespaces:   map[string]string{"user": "user:[1]", "mnt": "mnt:[1]", "pid": "pid:[4026531836]"},
			},
			{
				ID:         proc2ID,
				StableID:   "proc:101",
				PID:        101,
				Name:       "worker",
				FDComplete: true,
				Identity: domain.Credentials{
					UID:    [4]uint32{1000, 1000, 1000, 1000},
					GID:    [4]uint32{1000, 1000, 1000, 1000},
					UIDMap: "0 0 4294967295\n",
					GIDMap: "0 0 4294967295\n",
				},
				Capabilities: map[string]uint64{"eff": 0},
				Namespaces:   map[string]string{"user": "user:[1]", "mnt": "mnt:[1]", "pid": "pid:[4026531836]"},
			},
		},
	}

	g, err := Build(s)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if len(s.Graph.Edges) == 0 {
		t.Fatalf("expected edges in graph")
	}

	// Verify expected security edges were produced (including conditional authz edges under AppArmor).
	edgeTypes := map[string]bool{}
	for _, e := range s.Graph.Edges {
		edgeTypes[e.Type] = true
	}
	for _, want := range []string{EdgeOwnedBy, EdgeRestrictedBy, EdgeVerifiedAgainst, EdgeRunsAs, EdgeListensOn, EdgeLoadedFrom, EdgeConfinedBy, EdgeDependsOn, EdgeCanWrite, EdgeCanExecute, EdgeCanRead, EdgeSharesNamespaceWith, "MOUNTS", "BELONGS_TO_CONTAINER"} {
		if !edgeTypes[want] {
			t.Fatalf("expected edge type %q in %v", want, edgeTypes)
		}
	}

	// Trace paths through the constructed graph.
	paths := g.TracePaths(proc1ID, 3, 20)
	if len(paths) == 0 {
		t.Fatalf("expected trace paths from proc1")
	}

	// Verify buildAuthzFileMeta mount options (noexec, idmapped, ReadOnly fallback without mount).
	roNoMount := buildAuthzFileMeta(domain.File{Path: "/x", ReadOnly: domain.Observed}, nil)
	if roNoMount.Mount == nil || !roNoMount.Mount.ReadOnly {
		t.Fatalf("expected synthetic ro mount when ReadOnly observed without mount")
	}
	allOptsMeta := buildAuthzFileMeta(
		domain.File{Path: "/mnt/a", ReadOnly: domain.Observed, MountNamespace: "mnt:[1]"},
		[]domain.Mount{
			{Target: "/mnt", Namespace: "mnt:[2]", Options: []string{"ro"}},
			{Target: "/mnt", Namespace: "mnt:[1]", Options: []string{"ro", "nosuid", "nodev", "noexec", "idmapped"}},
		},
	)
	if allOptsMeta.Mount == nil || !allOptsMeta.Mount.NoExec || !allOptsMeta.Mount.IDMapped || !allOptsMeta.Mount.NoSUID || !allOptsMeta.Mount.NoDev || !allOptsMeta.Mount.ReadOnly {
		t.Fatalf("unexpected mount flags: %+v", allOptsMeta.Mount)
	}

	// Verify buildAuthzSubject with "eff" fallback key.
	sub := buildAuthzSubject(domain.Process{Capabilities: map[string]uint64{"eff": 4}}, "user:[1]", "selinux", "enforcing")
	if sub.CapEffective != 4 || sub.MACSystem != "selinux" {
		t.Fatalf("unexpected buildAuthzSubject: %+v", sub)
	}

	// Verify ancestorsForFileScoped fallback to unscoped metadata.
	metas := map[string]authz.FileMeta{
		nsPathKey("", "/"):    {Path: "/", IsDir: true},
		nsPathKey("", "/etc"): {Path: "/etc", IsDir: true},
	}
	ancs, keys := ancestorsForFileScoped("mnt:[9]", "/etc/passwd", metas)
	if len(ancs) != 2 || len(keys) != 2 {
		t.Fatalf("expected 2 fallback ancestors, got %d", len(ancs))
	}
}

func TestBuildContextCancellationAndTargetCap(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	hostID := domain.Hash("host", "cap")
	s := &domain.Snapshot{
		Completed: now,
		Host:      domain.Host{ID: hostID, UserNamespace: "user:[1]"},
		Observations: []domain.Observation{
			domain.Fact(hostID, "mac.selinux_mode", "enforcing", "sysfs", "mac", domain.Observed, now),
		},
	}
	// Create 130 candidate files so AuthzOmitted > 0.
	for i := 0; i < 130; i++ {
		fid := domain.Hash("f", fmt.Sprint(i))
		s.Files = append(s.Files, domain.File{
			ID:   fid,
			Path: fmt.Sprintf("/etc/cron.d/job-%03d", i),
			Kind: "cron",
			Mode: 0o100755,
			ACL:  domain.NotObserved,
		})
		s.Observations = append(s.Observations, domain.Fact(fid, "file.metadata", "0755", "stat", "fs", domain.Observed, now))
	}
	pid := domain.Hash("p", "1")
	s.Processes = []domain.Process{{ID: pid, StableID: "p1", Executable: "/bin/sh"}}
	s.Observations = append(s.Observations, domain.Fact(pid, "identity.euid", "0", "proc", "process", domain.Observed, now))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := BuildContext(ctx, s); err != nil {
		t.Fatalf("BuildContext cancelled failed: %v", err)
	}
	if s.Graph.Stats == nil || !s.Graph.Stats.Cancelled || s.Graph.Stats.AuthzOmitted != 2 {
		t.Fatalf("expected Cancelled=true and AuthzOmitted=2, got %+v", s.Graph.Stats)
	}
}
