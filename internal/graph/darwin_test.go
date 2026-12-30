package graph

import (
	"testing"
	"time"

	darwinauthz "github.com/jasonachkar/lasa/internal/authz/darwin"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestBuildDarwinExtensionsCompleteTrustGraph(t *testing.T) {
	now := time.Now().UTC()
	hostID := "darwin-host-1"
	procID := "proc-ssh"
	sockID := "sock-22"
	svcLaunchID := "svc-launch-agent"
	svcShareID := "svc-sharing-ssh"

	dirRoot := domain.File{ID: "f-root", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved}
	dirLib := domain.File{ID: "f-lib", Path: "/Library", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved}
	dirLD := domain.File{ID: "f-ld", Path: "/Library/LaunchDaemons", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved}
	writablePlist := domain.File{ID: "f-plist", Path: "/Library/LaunchDaemons/com.example.bad.plist", Mode: 0o100666, UID: 0, GID: 20, Kind: "launch_daemon", ACL: domain.NotObserved}
	launchBin := domain.File{ID: "f-bin", Path: "/usr/local/bin/bad-helper", Mode: 0o100755, UID: 0, GID: 0, Kind: "launch_executable", ACL: domain.NotObserved}

	// App bundle modifiable by staff (non-admin) + weakened code integrity.
	writableApp := domain.File{ID: "f-app", Path: "/Applications/Insecure.app", Mode: 0o040775, UID: 0, GID: 20, Kind: "app_bundle", ACL: domain.NotObserved}
	appExec := domain.File{ID: "f-app-exec", Path: "/Applications/Insecure.app/Contents/MacOS/Insecure", Mode: 0o100755, UID: 0, GID: 0, Kind: "app_executable", ACL: domain.NotObserved}

	// Second app bundle without separate executable file record (exercises NonAdminCanModify fallback).
	writableApp2 := domain.File{ID: "f-app2", Path: "/Applications/Bare.app", Mode: 0o040777, UID: 0, GID: 0, Kind: "app_bundle", ACL: domain.NotObserved}

	// Third app bundle with missing executable path in filesByPath (exercises fallback inside darwin.app.executable branch).
	writableApp3 := domain.File{ID: "f-app3", Path: "/Applications/MissingExec.app", Mode: 0o040777, UID: 0, GID: 0, Kind: "app_bundle", ACL: domain.NotObserved}

	// Launch agent with immutable flag on read-only mount (must NOT emit canModifyLaunchItem!).
	roPlist := domain.File{ID: "f-ro-plist", Path: "/System/Library/LaunchDaemons/com.apple.safe.plist", Mode: 0o100666, UID: 0, GID: 0, Kind: "launch_daemon", ACL: domain.NotObserved, Immutable: true, AppendOnly: true, ReadOnly: domain.Observed}

	// Launch item with unknown ACL (not Allow, not Conditional — must not emit).
	unknownACLPlist := domain.File{ID: "f-unk-plist", Path: "/Library/LaunchDaemons/com.example.unk.plist", Mode: 0o100644, UID: 0, GID: 0, Kind: "launch_daemon", ACL: domain.Unknown}

	// LaunchDaemon pointing to executable not present in snap.Files (exercises dynamic executable node creation).
	svcDynID := "svc-launch-dyn"

	// Unreferenced app ID for weakened_code_integrity node creation branch.
	orphanAppID := "orphan-weak-app"

	obs := []domain.Observation{
		domain.Fact(procID, "identity.euid", "0", "sysctl:kern.proc.all", "darwin", domain.Observed, now),
		domain.Fact(procID, "process.identity", "uid=0", "sysctl:kern.proc.all", "darwin", domain.Observed, now),
		domain.Fact(sockID, "socket.endpoint", "tcp 0.0.0.0:22", "xnu", "darwin", domain.Observed, now),
		domain.Fact(dirRoot.ID, "file.metadata", "mode=0755", "/", "darwin", domain.Observed, now),
		domain.Fact(dirLib.ID, "file.metadata", "mode=0755", "/Library", "darwin", domain.Observed, now),
		domain.Fact(dirLD.ID, "file.metadata", "mode=0755", "/Library/LaunchDaemons", "darwin", domain.Observed, now),
		domain.Fact(writablePlist.ID, "file.metadata", "mode=0666", writablePlist.Path, "darwin", domain.Observed, now),
		domain.Fact(writablePlist.ID, "darwin.authz.non_admin_modifiable", "world writable", writablePlist.Path, "darwin", domain.Observed, now),
		domain.Fact(launchBin.ID, "file.metadata", "mode=0755", launchBin.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp.ID, "file.metadata", "mode=0775", writableApp.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp.ID, "darwin.app.executable", appExec.Path, writableApp.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp.ID, "darwin.authz.non_admin_modifiable_bundle", "group staff writable", writableApp.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp.ID, "darwin.macho.weakened_code_integrity", "disable-library-validation,allow-dyld-environment-variables", appExec.Path, "darwin", domain.Observed, now),
		domain.Fact(appExec.ID, "file.metadata", "mode=0755", appExec.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp2.ID, "file.metadata", "mode=0777", writableApp2.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp3.ID, "file.metadata", "mode=0777", writableApp3.Path, "darwin", domain.Observed, now),
		domain.Fact(writableApp3.ID, "darwin.app.executable", "/Applications/MissingExec.app/Contents/MacOS/None", writableApp3.Path, "darwin", domain.Observed, now),
		domain.Fact(roPlist.ID, "file.metadata", "mode=0666", roPlist.Path, "darwin", domain.Observed, now),
		domain.Fact(unknownACLPlist.ID, "file.metadata", "mode=0644", unknownACLPlist.Path, "darwin", domain.Observed, now),
		domain.Fact(svcLaunchID, "darwin.launch.program", launchBin.Path, writablePlist.Path, "darwin", domain.Observed, now),
		domain.Fact(svcDynID, "darwin.launch.program", "/opt/custom/daemon", "/Library/LaunchDaemons/dyn.plist", "darwin", domain.Observed, now),
		domain.Fact(svcShareID, "darwin.sharing.exposed", "ssh", "/var/db/com.apple.xpc.launchd/disabled.plist", "darwin", domain.Observed, now),
		domain.Fact(orphanAppID, "darwin.macho.weakened_code_integrity", "allow-dyld-environment-variables", "", "darwin", domain.Observed, now),
		domain.Fact(hostID, "macos.software.homebrew.installed", "true", "/opt/homebrew/Cellar", "darwin", domain.Observed, now),
	}

	snap := &domain.Snapshot{
		Host:      domain.Host{ID: hostID, OS: "darwin", Architecture: "arm64"},
		Completed: now,
		Mounts: []domain.Mount{
			{ID: "mnt-root", Target: "/", Filesystem: "apfs", Options: []string{"rw"}},
			{ID: "mnt-sys", Target: "/System", Filesystem: "apfs", Options: []string{"ro", "noexec", "nosuid", "nodev"}},
		},
		Processes: []domain.Process{
			{
				ID: procID, StableID: "s-ssh", PID: 42, Name: "sshd", Executable: "/usr/sbin/sshd",
				Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}},
			},
		},
		Sockets: []domain.Socket{
			{ID: sockID, Protocol: "tcp", Address: "0.0.0.0", Port: 22, Owners: []string{procID}},
			{ID: "sock-unix", Protocol: "unix", Address: "/var/run/docker.sock", Owners: []string{procID}},
		},
		Services: []domain.Service{
			{ID: svcLaunchID, Name: "com.example.bad", Configuration: writablePlist.Path, Source: "launch_daemon"},
			{ID: svcDynID, Name: "com.example.dyn", Configuration: "/Library/LaunchDaemons/dyn.plist", Source: "launch_agent"},
			{ID: svcShareID, Name: "Remote Login (SSH)", Configuration: "/etc/ssh/sshd_config", Source: "darwin-sharing"},
		},
		Files: []domain.File{
			dirRoot, dirLib, dirLD, writablePlist, launchBin,
			writableApp, appExec, writableApp2, writableApp3,
			roPlist, unknownACLPlist,
		},
		Packages: []domain.Package{
			{Name: "openssl@3", Version: "3.0.1", Manager: "homebrew", Distro: "macos"},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2025-0001", Package: "openssl@3", InstalledVersion: "3.0.1", Severity: "HIGH"},
		},
		Observations: obs,
	}

	g, err := BuildDarwin(snap)
	if err != nil {
		t.Fatalf("BuildDarwin failed: %v", err)
	}

	seen := map[string]domain.Edge{}
	for _, e := range snap.Graph.Edges {
		seen[e.From+"|"+e.Type+"|"+e.To] = e
	}

	// 1. LaunchDaemon -> executes -> binary (observed).
	if e, ok := seen[svcLaunchID+"|"+EdgeExecutes+"|"+launchBin.ID]; !ok {
		t.Fatalf("missing executes edge from %s to %s", svcLaunchID, launchBin.ID)
	} else if e.Derivation != DerivationObserved || len(e.Evidence) == 0 {
		t.Fatalf("unexpected executes edge: %+v", e)
	}

	// 2. Non-admin -> canModifyLaunchItem -> writablePlist -> privilege boundary (derived).
	if e, ok := seen[darwinNonAdminPrincipalID+"|"+EdgeCanModifyLaunchItem+"|"+writablePlist.ID]; !ok {
		t.Fatalf("missing canModifyLaunchItem edge to %s", writablePlist.Path)
	} else if e.Derivation != DerivationDerived {
		t.Fatalf("expected derived derivation, got %q", e.Derivation)
	}
	if _, ok := seen[writablePlist.ID+"|"+EdgeCanModifyLaunchItem+"|"+darwinPrivilegeBoundaryID]; !ok {
		t.Fatalf("missing privilege boundary edge from writable LaunchDaemon")
	}

	// Read-only immutable plist must NOT be non-admin modifiable.
	if _, ok := seen[darwinNonAdminPrincipalID+"|"+EdgeCanModifyLaunchItem+"|"+roPlist.ID]; ok {
		t.Fatalf("read-only immutable plist must not emit canModifyLaunchItem edge")
	}

	// 3. Non-admin -> canModifyAppBundle -> writableApp (derived).
	for _, appID := range []string{writableApp.ID, writableApp2.ID, writableApp3.ID} {
		if e, ok := seen[darwinNonAdminPrincipalID+"|"+EdgeCanModifyAppBundle+"|"+appID]; !ok {
			t.Fatalf("missing canModifyAppBundle edge to %s", appID)
		} else if e.Derivation != DerivationDerived {
			t.Fatalf("expected derived derivation for %s, got %q", appID, e.Derivation)
		}
	}

	// 4. Weakened code integrity (observed).
	if e, ok := seen[writableApp.ID+"|"+EdgeWeakenedCodeIntegrity+"|"+darwinCodeIntegrityNodeID]; !ok {
		t.Fatalf("missing weakenedCodeIntegrity edge for %s", writableApp.ID)
	} else if e.Derivation != DerivationObserved {
		t.Fatalf("expected observed derivation, got %q", e.Derivation)
	}
	if _, ok := seen[orphanAppID+"|"+EdgeWeakenedCodeIntegrity+"|"+darwinCodeIntegrityNodeID]; !ok {
		t.Fatalf("missing weakenedCodeIntegrity edge for orphan app")
	}

	// 5. Exposed service edges (both process -> socket and host -> sharing service).
	if e, ok := seen[procID+"|"+EdgeExposesService+"|"+sockID]; !ok {
		t.Fatalf("missing exposesService edge from process to socket")
	} else if e.Derivation != DerivationObserved {
		t.Fatalf("expected observed derivation, got %q", e.Derivation)
	}
	if _, ok := seen[hostID+"|"+EdgeExposesService+"|"+svcShareID]; !ok {
		t.Fatalf("missing exposesService edge from host to sharing service")
	}

	// 6. Homebrew package -> verifiedAgainst -> vulnerability (observed).
	pkgNodeID := domain.Hash(hostID, "package", "homebrew", "openssl@3", "3.0.1")
	vulnNodeID := domain.Hash(hostID, "vuln", "CVE-2025-0001", "openssl@3")
	if e, ok := seen[pkgNodeID+"|"+EdgeVerifiedAgainst+"|"+vulnNodeID]; !ok {
		t.Fatalf("missing verifiedAgainst edge from Homebrew pkg to CVE")
	} else if e.Derivation != DerivationObserved {
		t.Fatalf("expected observed derivation for Darwin package verification, got %q", e.Derivation)
	}

	// Verify TracePaths traverses non-admin -> writable LaunchDaemon -> privilege boundary!
	paths := g.TracePaths(darwinNonAdminPrincipalID, 4, 32)
	foundChain := false
	for _, p := range paths {
		if len(p.Nodes) == 3 && p.Nodes[1] == writablePlist.ID && p.Nodes[2] == darwinPrivilegeBoundaryID {
			foundChain = true
			break
		}
	}
	if !foundChain {
		t.Fatalf("expected TracePaths to discover 2-hop non-admin -> LaunchDaemon -> privilege boundary chain")
	}
}

func TestBuildDarwinExtensionsNilAndMissingEvidenceSafety(t *testing.T) {
	if err := BuildDarwinExtensions(nil, nil, nil); err != nil {
		t.Fatalf("nil inputs should be no-op, got %v", err)
	}
	g := New()
	if err := EnrichDarwinTrustGraph(g, nil, nil); err != nil {
		t.Fatalf("nil snap should be no-op, got %v", err)
	}

	// Snapshot with files/services/sockets/vulns but ZERO observations: must add zero edges and zero errors!
	snap := &domain.Snapshot{
		Host: domain.Host{ID: "darwin-empty", OS: "darwin"},
		Files: []domain.File{
			{ID: "f-no-ev", Path: "/Library/LaunchDaemons/noev.plist", Mode: 0o100777, Kind: "launch_daemon", ACL: domain.NotObserved},
			{ID: "f-no-kind", Path: "/tmp/plain", Mode: 0o100644},
		},
		Services: []domain.Service{
			{ID: "svc-1", Name: "com.test", Source: "launch_daemon"},
		},
		Sockets: []domain.Socket{
			{ID: "sock-1", Protocol: "tcp", Address: "0.0.0.0", Port: 8080, Owners: []string{"missing-proc"}},
		},
		Packages:        []domain.Package{{Name: "curl", Version: "8.0.0", Manager: "homebrew"}},
		Vulnerabilities: []domain.Vulnerability{{ID: "CVE-2025-9999", Package: "curl"}},
	}
	if err := EnrichDarwinTrustGraph(g, snap, nil); err != nil {
		t.Fatalf("EnrichDarwinTrustGraph failed on empty observations: %v", err)
	}
	exported := g.Export()
	if len(exported.Edges) != 0 {
		t.Fatalf("expected 0 edges when observations are absent (strict provenance), got %d: %+v", len(exported.Edges), exported.Edges)
	}
}

func TestBuildDarwinExtensionsHelpersAndDirectInvocation(t *testing.T) {
	now := time.Now().UTC()
	hostID := "darwin-direct"
	g := New()

	// Socket owned by a process node already in g, with no observations on proc or sock -> skipped cleanly.
	g.AddNode(domain.Node{ID: "p-no-ev", Kind: "process", Label: "demo"})
	// Service with empty/dot program path -> skipped cleanly.
	oEmpty := domain.Fact("svc-empty", "darwin.launch.program", "   ", "/Library/LaunchDaemons/x.plist", "darwin", domain.Observed, now)
	// Sharing service when hostID node is not yet in g -> creates host node and links.
	oShare := domain.Fact("svc-share", "darwin.sharing.exposed", "smb", "disabled.plist", "darwin", domain.Observed, now)
	// Package + vuln using pkg.count evidence.
	oPkg := domain.Fact(hostID, "pkg.count", "1", "darwin:inventory", "darwin", domain.Observed, now)

	snap := &domain.Snapshot{
		Host: domain.Host{ID: hostID, OS: "darwin"},
		Services: []domain.Service{
			{ID: "svc-empty", Name: "empty", Source: "privileged_helper"},
			{ID: "svc-share", Name: "SMB", Source: "darwin-sharing"},
		},
		Sockets: []domain.Socket{
			{ID: "s-no-ev", Protocol: "tcp", Address: "127.0.0.1", Port: 9000, Owners: []string{"p-no-ev"}},
		},
		Packages:        []domain.Package{{Name: "jq", Version: "1.7", Manager: "homebrew"}},
		Vulnerabilities: []domain.Vulnerability{{ID: "CVE-2025-1111", Package: "jq"}},
		Observations:    []domain.Observation{oEmpty, oShare, oPkg},
	}

	if err := BuildDarwinExtensions(g, snap, nil); err != nil {
		t.Fatalf("BuildDarwinExtensions direct call failed: %v", err)
	}
	exp := g.Export()
	if len(exp.Edges) != 2 {
		t.Fatalf("expected 2 edges (sharing + pkg vuln), got %d: %+v", len(exp.Edges), exp.Edges)
	}

	if got := dedupSorted(nil); got != nil {
		t.Fatalf("expected nil for empty dedupSorted, got %v", got)
	}
	if got := dedupSorted([]string{"b", "", "a", "b"}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("unexpected dedupSorted output: %v", got)
	}
	if !isDarwinLaunchSource("user_launch_agent") || isDarwinLaunchSource("other") {
		t.Fatalf("unexpected isDarwinLaunchSource behavior")
	}
}

func TestToDarwinAuthzMetaMountNormalization(t *testing.T) {
	mounts := []domain.Mount{
		{Target: "", Options: []string{"ro"}},
		{Target: "/", Options: []string{"rw"}},
		{Target: "/Applications/", Options: []string{"ro", "noexec"}},
		{Target: "/Applications/Sub", Options: []string{"nosuid"}},
		{Target: "/System/Volumes/Data///", Options: []string{"nodev"}},
	}

	// Empty mount target must not match every path and make it appear read-only.
	metaEmpty := toDarwinAuthzMeta(domain.File{Path: "/usr/local/bin/tool", Mode: 0o100755}, []domain.Mount{{Target: "", Options: []string{"ro"}}})
	if metaEmpty.MountFlags&darwinauthz.MntReadOnly != 0 {
		t.Fatalf("empty mount target must not match /usr/local/bin/tool, got flags %#x", metaEmpty.MountFlags)
	}
	metaRoot := toDarwinAuthzMeta(domain.File{Path: "/usr/local/bin/tool", Mode: 0o100755}, mounts)
	if metaRoot.MountFlags&darwinauthz.MntReadOnly != 0 {
		t.Fatalf("empty mount target must not match /usr/local/bin/tool, got flags %#x", metaRoot.MountFlags)
	}

	// Trailing slash on "/Applications/" must still match "/Applications" and "/Applications/Foo.app".
	metaAppsDir := toDarwinAuthzMeta(domain.File{Path: "/Applications", Mode: 0o040755}, mounts)
	if metaAppsDir.MountFlags&(darwinauthz.MntReadOnly|darwinauthz.MntNoExec) != darwinauthz.MntReadOnly|darwinauthz.MntNoExec {
		t.Fatalf("expected /Applications to inherit ro,noexec from /Applications/, got flags %#x", metaAppsDir.MountFlags)
	}
	metaAppsChild := toDarwinAuthzMeta(domain.File{Path: "/Applications/Foo.app", Mode: 0o040755}, mounts)
	if metaAppsChild.MountFlags&(darwinauthz.MntReadOnly|darwinauthz.MntNoExec) != darwinauthz.MntReadOnly|darwinauthz.MntNoExec {
		t.Fatalf("expected /Applications/Foo.app to inherit ro,noexec from /Applications/, got flags %#x", metaAppsChild.MountFlags)
	}

	// Sibling "/Applications2/Foo.app" must NOT match "/Applications/", only "/".
	metaSibling := toDarwinAuthzMeta(domain.File{Path: "/Applications2/Foo.app", Mode: 0o040755}, mounts)
	if metaSibling.MountFlags != 0 {
		t.Fatalf("expected /Applications2/Foo.app to match only / (rw), got flags %#x", metaSibling.MountFlags)
	}

	// Normalized length must let "/Applications/Sub" win over "/Applications/" if longer.
	mountsSkew := []domain.Mount{
		{Target: "/Apps///////", Options: []string{"ro"}},
		{Target: "/Apps/Sub", Options: []string{"nosuid"}},
	}
	metaSub := toDarwinAuthzMeta(domain.File{Path: "/Apps/Sub/bin", Mode: 0o100755}, mountsSkew)
	if metaSub.MountFlags != darwinauthz.MntNoSUID {
		t.Fatalf("expected normalized /Apps/Sub (nosuid) to beat /Apps/////// (ro), got flags %#x", metaSub.MountFlags)
	}
}
