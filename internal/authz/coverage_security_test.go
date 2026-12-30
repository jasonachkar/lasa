package authz

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestAccessModeAndSubjectHelpers(t *testing.T) {
	if got := AccessRead.String(); got != "read" {
		t.Fatalf("AccessRead.String() = %q", got)
	}
	if got := AccessWrite.String(); got != "write" {
		t.Fatalf("AccessWrite.String() = %q", got)
	}
	if got := AccessExecute.String(); got != "execute" {
		t.Fatalf("AccessExecute.String() = %q", got)
	}
	if got := AccessMode(0x99).String(); got != "unknown" {
		t.Fatalf("invalid AccessMode.String() = %q", got)
	}

	s := Subject{EffectiveUID: 1000, EffectiveGID: 2000, CapEffective: 1 << CapDACOverride}
	if s.fsuid() != 1000 || s.fsgid() != 2000 {
		t.Fatalf("expected fallback to effective IDs, got fsuid=%d fsgid=%d", s.fsuid(), s.fsgid())
	}
	s.HasFSUID, s.FSUID = true, 1001
	s.HasFSGID, s.FSGID = true, 2001
	if s.fsuid() != 1001 || s.fsgid() != 2001 {
		t.Fatalf("expected explicit fs IDs, got fsuid=%d fsgid=%d", s.fsuid(), s.fsgid())
	}
	if s.HasCap(64) {
		t.Fatalf("HasCap(64) must return false")
	}
	if !s.HasCap(CapDACOverride) {
		t.Fatalf("expected CapDACOverride")
	}

	// TranslateID skips zero-length entries and returns OverflowID on miss.
	maps := []IDMapping{{InsideID: 0, OutsideID: 1000, Length: 0}, {InsideID: 10, OutsideID: 5000, Length: 5}}
	if out, ok := TranslateID(12, maps); !ok || out != 5002 {
		t.Fatalf("TranslateID(12) = (%d,%v), want (5002,true)", out, ok)
	}
	if out, ok := TranslateID(0, maps); ok || out != OverflowID {
		t.Fatalf("TranslateID(0) = (%d,%v), want (%d,false)", out, ok, OverflowID)
	}
}

func TestUserNamespaceRootAndCapabilityScoping(t *testing.T) {
	// InitialNSRootStatus branches
	nonZero := Subject{EffectiveUID: 1000}
	if ok, out := nonZero.InitialNSRootStatus(); ok || out != OutcomeDeny || nonZero.InUserNamespaceRoot() {
		t.Fatalf("non-zero uid should deny initial root: (%v,%s)", ok, out)
	}
	remappedNS := Subject{EffectiveUID: 0, UserNamespace: "user:[2]", InitialUserNS: "user:[1]"}
	if ok, out := remappedNS.InitialNSRootStatus(); ok || out != OutcomeDeny || !remappedNS.InUserNamespaceRoot() {
		t.Fatalf("non-initial userns root: (%v,%s) inUserNS=%v", ok, out, remappedNS.InUserNamespaceRoot())
	}
	noMap := Subject{EffectiveUID: 0, UserNamespace: "user:[1]", InitialUserNS: "user:[1]"}
	if ok, out := noMap.InitialNSRootStatus(); ok || out != OutcomeUnknown || noMap.InUserNamespaceRoot() {
		t.Fatalf("missing uid_map must be Unknown: (%v,%s)", ok, out)
	}
	unmappedZero := Subject{
		EffectiveUID:  0,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 1000, OutsideID: 1000, Length: 1}},
	}
	if ok, out := unmappedZero.InitialNSRootStatus(); ok || out != OutcomeDeny || !unmappedZero.InUserNamespaceRoot() {
		t.Fatalf("unmapped 0 must deny initial root: (%v,%s)", ok, out)
	}
	remappedZero := Subject{
		EffectiveUID:  0,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 100000, Length: 65536}},
	}
	if ok, out := remappedZero.InitialNSRootStatus(); ok || out != OutcomeDeny || !remappedZero.InUserNamespaceRoot() {
		t.Fatalf("remapped 0->100000 must deny initial root: (%v,%s)", ok, out)
	}
	realRoot := Subject{
		EffectiveUID:  0,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 0, Length: 4294967295}},
	}
	if !realRoot.IsInitialNSRoot() || realRoot.InUserNamespaceRoot() {
		t.Fatalf("verified initial root failed")
	}

	// HasCapabilityForResource branches
	if got := (Subject{CapEffective: 0}).HasCapabilityForResource(CapDACOverride, ""); got != OutcomeDeny {
		t.Fatalf("missing cap = %s, want deny", got)
	}
	sameNS := Subject{CapEffective: 1 << CapDACOverride, UserNamespace: "user:[9]"}
	if got := sameNS.HasCapabilityForResource(CapDACOverride, "user:[9]"); got != OutcomeAllow {
		t.Fatalf("same userns cap = %s, want allow", got)
	}
	initCapBadMap := Subject{
		CapEffective:  1 << CapDACOverride,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 100000, Length: 100}},
	}
	if got := initCapBadMap.HasCapabilityForResource(CapDACOverride, ""); got != OutcomeDeny {
		t.Fatalf("initial ns with remapped 0->100000 = %s, want deny", got)
	}
	userNSRootCap := Subject{
		EffectiveUID:  0,
		CapEffective:  1 << CapDACOverride,
		UserNamespace: "user:[2]",
		InitialUserNS: "user:[1]",
	}
	if got := userNSRootCap.HasCapabilityForResource(CapDACOverride, ""); got != OutcomeDeny {
		t.Fatalf("userns root targeting host = %s, want deny", got)
	}
	if got := userNSRootCap.HasCapabilityForResource(CapDACOverride, "user:[3]"); got != OutcomeUnknown {
		t.Fatalf("userns root targeting sibling ns = %s, want unknown", got)
	}
	nonRootRemappedCap := Subject{
		EffectiveUID: 1000,
		CapEffective: 1 << CapDACOverride,
		UIDMap:       []IDMapping{{InsideID: 0, OutsideID: 100000, Length: 65536}},
	}
	if got := nonRootRemappedCap.HasCapabilityForResource(CapDACOverride, ""); got != OutcomeDeny {
		t.Fatalf("non-root remapped cap targeting host = %s, want deny", got)
	}
	if got := nonRootRemappedCap.HasCapabilityForResource(CapDACOverride, "user:[3]"); got != OutcomeUnknown {
		t.Fatalf("non-root remapped cap targeting named ns = %s, want unknown", got)
	}
	unanchoredCap := Subject{
		EffectiveUID: 1000,
		CapEffective: 1 << CapDACOverride,
	}
	if got := unanchoredCap.HasCapabilityForResource(CapDACOverride, ""); got != OutcomeUnknown {
		t.Fatalf("unanchored cap = %s, want unknown", got)
	}
}

func TestEffectiveNewObjectACL(t *testing.T) {
	// Without default ACL: umask applied.
	acls, mode := EffectiveNewObjectACL(FileMeta{Path: "/d", IsDir: true}, 0o666, 0o027)
	if len(acls) != 0 || mode != 0o640 {
		t.Fatalf("no defaults: got acls=%v mode=%04o, want nil/0640", acls, mode)
	}

	// Default ACL WITHOUT mask: GROUP_OBJ intersected with createMode group bits.
	dirNoMask := FileMeta{
		Path:  "/d",
		IsDir: true,
		ACL: []ACLEntry{
			{Tag: ACLUserObj, Perms: 0o7, Default: true},
			{Tag: ACLGroupObj, Perms: 0o7, Default: true},
			{Tag: ACLOther, Perms: 0o5, Default: true},
		},
	}
	acls, mode = EffectiveNewObjectACL(dirNoMask, 0o640, 0o077)
	if len(acls) != 3 || mode != 0o640 {
		t.Fatalf("defaults without mask: got len=%d mode=%04o, want 3/0640", len(acls), mode)
	}

	// Default ACL WITH mask: MASK intersected with createMode group bits, GROUP_OBJ untouched.
	dirWithMask := FileMeta{
		Path:  "/d",
		IsDir: true,
		ACL: []ACLEntry{
			{Tag: ACLUserObj, Perms: 0o7, Default: true},
			{Tag: ACLUser, ID: 1000, Perms: 0o6, Default: true},
			{Tag: ACLGroupObj, Perms: 0o7, Default: true},
			{Tag: ACLMask, Perms: 0o6, Default: true},
			{Tag: ACLOther, Perms: 0o4, Default: true},
		},
	}
	acls, mode = EffectiveNewObjectACL(dirWithMask, 0o644, 0o077)
	if len(acls) != 5 || mode != 0o644 {
		t.Fatalf("defaults with mask: got len=%d mode=%04o, want 5/0644", len(acls), mode)
	}
}

func TestDirectoryOperationsAndStickyBit(t *testing.T) {
	rootAnc := FileMeta{Path: "/", IsDir: true, Mode: 0o755, UID: 0, GID: 0, ACLKnown: true}
	alice := Subject{EffectiveUID: 1000, EffectiveGID: 1000, UserNamespace: "user:[1]", InitialUserNS: "user:[1]"}

	// CanTraverse edge cases: root, ".", non-directory ancestor, unknown ACL ancestor.
	if d := CanTraverse(alice, "/", nil); d.Outcome != OutcomeAllow {
		t.Fatalf("traverse root = %s", d.Outcome)
	}
	if d := CanTraverse(alice, ".", nil); d.Outcome != OutcomeAllow {
		t.Fatalf("traverse dot = %s", d.Outcome)
	}
	nonDirAnc := FileMeta{Path: "/file", IsDir: false, Mode: 0o755, UID: 0, GID: 0, ACLKnown: true}
	if d := CanTraverse(alice, "/file/child", []FileMeta{rootAnc, nonDirAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("non-dir ancestor = %s, want deny", d.Outcome)
	}
	unknownACLAnc := FileMeta{Path: "/priv", IsDir: true, Mode: 0o755, UID: 0, GID: 0, ACLKnown: false}
	if d := CanTraverse(alice, "/priv/child", []FileMeta{rootAnc, unknownACLAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("unknown ACL ancestor = %s, want unknown", d.Outcome)
	}
	if dirs := parentDirs(""); dirs != nil {
		t.Fatalf("parentDirs('') = %v", dirs)
	}
	if dirs := parentDirs("a/b/c"); len(dirs) != 3 || dirs[0] != "." || dirs[2] != "a/b" {
		t.Fatalf("parentDirs('a/b/c') = %v", dirs)
	}

	// CanCreateInDir edge cases.
	notDir := FileMeta{Path: "/f", IsDir: false, Mode: 0o777, ACLKnown: true}
	if d := CanCreateInDir(alice, notDir, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("create in non-dir = %s", d.Outcome)
	}
	noSearchDir := FileMeta{Path: "/d", IsDir: true, Mode: 0o666, UID: 0, GID: 0, ACLKnown: true}
	if d := CanCreateInDir(alice, noSearchDir, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("create in dir without +x = %s", d.Outcome)
	}
	appendDir := FileMeta{Path: "/a", IsDir: true, Mode: 0o777, UID: 0, GID: 0, ACLKnown: true, AppendOnly: true}
	if d := CanCreateInDir(alice, appendDir, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("create in append-only dir should be allow, got %s (%s)", d.Outcome, d.Reason)
	}
	// CanCreateInDir with missing ancestor -> Unknown
	if d := CanCreateInDir(alice, FileMeta{Path: "/sub/d", IsDir: true, Mode: 0o777, ACLKnown: true}, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("create with missing ancestor = %s", d.Outcome)
	}

	// CanUnlinkInDir edge cases: non-dir, append-only dir, no +x, sticky bit (owner, dir owner, CAP_FOWNER allow, CAP_FOWNER unknown, denied).
	if d := CanUnlinkInDir(alice, notDir, 1000, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("unlink in non-dir = %s", d.Outcome)
	}
	if d := CanUnlinkInDir(alice, appendDir, 1000, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("unlink in append-only dir = %s", d.Outcome)
	}
	if d := CanUnlinkInDir(alice, noSearchDir, 1000, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("unlink in dir without +x = %s", d.Outcome)
	}
	if d := CanUnlinkInDir(alice, FileMeta{Path: "/sub/d", IsDir: true, Mode: 0o777, ACLKnown: true}, 1000, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("unlink with missing ancestor = %s", d.Outcome)
	}

	stickyDir := FileMeta{Path: "/tmp", IsDir: true, Mode: 0o1777, UID: 0, GID: 0, ACLKnown: true}
	if d := CanUnlinkInDir(alice, stickyDir, 2000, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("sticky unlink by non-owner = %s, want deny", d.Outcome)
	}
	if d := CanUnlinkInDir(alice, stickyDir, 1000, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("sticky unlink by entry owner = %s, want allow", d.Outcome)
	}
	capFownerUnknown := Subject{EffectiveUID: 1000, CapEffective: 1 << CapFOwner}
	if d := CanUnlinkInDir(capFownerUnknown, stickyDir, 2000, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("sticky unlink with unanchored CAP_FOWNER = %s, want unknown", d.Outcome)
	}
	capFownerHost := Subject{
		EffectiveUID:  1000,
		CapEffective:  1 << CapFOwner,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 0, Length: 65536}},
	}
	if d := CanUnlinkInDir(capFownerHost, stickyDir, 2000, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("sticky unlink with host CAP_FOWNER = %s, want allow", d.Outcome)
	}

	// CanReplaceEntry edge cases.
	targetImmutable := FileMeta{Path: "/d/t", Mode: 0o600, UID: 0, Immutable: true, ACLKnown: true}
	writableDir := FileMeta{Path: "/d", IsDir: true, Mode: 0o777, UID: 0, ACLKnown: true}
	if d := CanReplaceEntry(alice, writableDir, targetImmutable, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("replace immutable target = %s, want deny", d.Outcome)
	}
	targetNormal := FileMeta{Path: "/d/t", Mode: 0o600, UID: 0, ACLKnown: true}
	if d := CanReplaceEntry(alice, writableDir, targetNormal, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("replace normal target in writable dir = %s, want allow", d.Outcome)
	}
	if d := CanReplaceEntry(alice, stickyDir, FileMeta{Path: "/tmp/t", UID: 2000, ACLKnown: true}, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("replace in sticky dir owned by other = %s, want deny", d.Outcome)
	}

	// CanRename edge cases: src deny, dst exists (unlink) deny/allow, dst absent (create) conditional/allow.
	if d := CanRename(alice, stickyDir, 2000, writableDir, false, 0, []FileMeta{rootAnc}, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("rename denied at src = %s", d.Outcome)
	}
	if d := CanRename(alice, writableDir, 1000, stickyDir, true, 2000, []FileMeta{rootAnc}, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("rename overwriting sticky entry owned by other = %s", d.Outcome)
	}
	nfsDst := FileMeta{
		Path:     "/nfs",
		IsDir:    true,
		Mode:     0o777,
		UID:      0,
		ACLKnown: true,
		Mount:    &MountInfo{Target: "/nfs", Filesystem: "nfs4"},
	}
	if d := CanRename(alice, writableDir, 1000, nfsDst, false, 0, []FileMeta{rootAnc}, []FileMeta{rootAnc}); d.Outcome != OutcomeConditional {
		t.Fatalf("rename to NFS dst = %s, want conditional", d.Outcome)
	}
	if d := CanRename(alice, writableDir, 1000, writableDir, true, 1000, []FileMeta{rootAnc}, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("rename overwriting own entry = %s, want allow", d.Outcome)
	}
}

func TestEvaluateExecPrivilegeAndMounts(t *testing.T) {
	rootAnc := FileMeta{Path: "/", IsDir: true, Mode: 0o755, ACLKnown: true}
	alice := Subject{EffectiveUID: 1000, EffectiveGID: 1000, MountNamespace: "mnt:[1]"}

	noExecBin := FileMeta{
		Path:     "/tmp/bin",
		Mode:     0o4755,
		UID:      0,
		GID:      0,
		ACLKnown: true,
		Mount:    &MountInfo{Target: "/tmp", Namespace: "mnt:[1]", NoExec: true},
	}
	res := EvaluateExecPrivilege(alice, noExecBin, []FileMeta{rootAnc, {Path: "/tmp", IsDir: true, Mode: 0o755, ACLKnown: true}})
	if res.Allowed || len(res.BlockedByMountFlags) != 1 || res.BlockedByMountFlags[0] != "noexec" {
		t.Fatalf("noexec exec privilege = %+v", res)
	}

	noSUIDBin := FileMeta{
		Path:             "/opt/bin",
		Mode:             0o6755,
		UID:              0,
		GID:              0,
		FileCapPermitted: 1 << CapNetRaw,
		ACLKnown:         true,
		Mount:            &MountInfo{Target: "/opt", Namespace: "mnt:[1]", NoSUID: true},
	}
	optAnc := FileMeta{Path: "/opt", IsDir: true, Mode: 0o755, ACLKnown: true}
	res = EvaluateExecPrivilege(alice, noSUIDBin, []FileMeta{rootAnc, optAnc})
	if !res.Allowed || res.ElevatesUID || res.ElevatesGID || res.GrantsFileCaps || len(res.BlockedByMountFlags) != 1 || res.BlockedByMountFlags[0] != "nosuid" {
		t.Fatalf("nosuid exec privilege = %+v", res)
	}

	idmappedBin := FileMeta{
		Path:             "/opt/suid",
		Mode:             0o6755,
		UID:              0,
		GID:              0,
		FileCapPermitted: 1 << CapNetBindSvc,
		ACLKnown:         true,
		Mount: &MountInfo{
			Target:    "/opt",
			Namespace: "mnt:[1]",
			IDMapped:  true,
			IDMap:     []IDMapping{{InsideID: 0, OutsideID: 2000, Length: 100}},
		},
	}
	res = EvaluateExecPrivilege(alice, idmappedBin, []FileMeta{rootAnc, optAnc})
	if !res.Allowed || !res.ElevatesUID || res.TargetUID != 2000 || !res.ElevatesGID || res.TargetGID != 2000 || !res.GrantsFileCaps {
		t.Fatalf("idmapped suid/sgid/caps = %+v", res)
	}
	// Unmapped owner on idmapped mount resolves to OverflowID.
	unmappedOwner := FileMeta{
		UID:   9999,
		GID:   9999,
		Mount: &MountInfo{IDMapped: true, IDMap: []IDMapping{{InsideID: 0, OutsideID: 2000, Length: 100}}},
	}
	if effectiveOwnerUID(unmappedOwner) != OverflowID || effectiveOwnerGID(unmappedOwner) != OverflowID {
		t.Fatalf("unmapped idmapped owner should return OverflowID")
	}

	// Mount namespace mismatch, one-sided namespace, missing idmap, nodev, ro, immutable, append-only, remote FS, MAC unknown/enforcing.
	if d := CanRead(alice, FileMeta{Path: "/opt/f", Mode: 0o644, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[2]"}}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("mnt ns mismatch = %s, want unknown", d.Outcome)
	}
	if d := CanRead(Subject{EffectiveUID: 1000}, FileMeta{Path: "/opt/f", Mode: 0o644, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[1]"}}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("one-sided mnt ns = %s, want unknown", d.Outcome)
	}
	if d := CanRead(alice, FileMeta{Path: "/opt/f", Mode: 0o644, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[1]", IDMapped: true}}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("idmapped without table = %s, want unknown", d.Outcome)
	}
	if d := CanRead(alice, FileMeta{Path: "/opt/dev0", IsDevice: true, Mode: 0o666, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[1]", NoDev: true}}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("nodev device read = %s, want deny", d.Outcome)
	}
	if d := CanWrite(alice, FileMeta{Path: "/opt/f", Mode: 0o666, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[1]", ReadOnly: true}}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("ro mount write = %s, want deny", d.Outcome)
	}
	if d := CanWrite(alice, FileMeta{Path: "/opt/f", Mode: 0o666, Immutable: true, ACLKnown: true}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("immutable write = %s, want deny", d.Outcome)
	}
	if d := CanWrite(alice, FileMeta{Path: "/opt/f", Mode: 0o666, AppendOnly: true, ACLKnown: true}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeConditional {
		t.Fatalf("append-only write = %s, want conditional", d.Outcome)
	}
	for _, fs := range []string{"nfs", "nfs4", "cifs", "smb3", "fuse.sshfs"} {
		d := CanRead(alice, FileMeta{Path: "/opt/f", Mode: 0o644, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[1]", Filesystem: fs}}, []FileMeta{rootAnc, optAnc})
		if d.Outcome != OutcomeConditional {
			t.Fatalf("remote fs %s = %s, want conditional", fs, d.Outcome)
		}
	}
	macUnknown := Subject{EffectiveUID: 1000, MACState: "unknown", MACLabel: "unconfined_t"}
	if d := CanRead(macUnknown, FileMeta{Path: "/opt/f", Mode: 0o644, ACLKnown: true}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeConditional || !strings.Contains(d.RestrictingMechanisms[0], "mac_state_unknown:mac:unconfined_t") {
		t.Fatalf("mac unknown = %+v", d)
	}
	macEnf := Subject{EffectiveUID: 1000, MACSystem: "selinux", MACState: "enforcing", MACLabel: "httpd_t"}
	if d := CanRead(macEnf, FileMeta{Path: "/opt/f", Mode: 0o644, ACLKnown: true}, []FileMeta{rootAnc, optAnc}); d.Outcome != OutcomeConditional || !strings.Contains(d.RestrictingMechanisms[0], "mac_enforcing:selinux:httpd_t") {
		t.Fatalf("mac enforcing = %+v", d)
	}
}

func TestEvalDACACLAndCrossUserNS(t *testing.T) {
	rootAnc := FileMeta{Path: "/", IsDir: true, Mode: 0o755, ACLKnown: true}

	// Cross-user-namespace non-initial target -> Unknown.
	subNS := Subject{EffectiveUID: 0, UserNamespace: "user:[2]", InitialUserNS: "user:[1]"}
	otherNSFile := FileMeta{Path: "/f", Mode: 0o644, OwnerUserNS: "user:[3]", ACLKnown: true}
	if d := CanRead(subNS, otherNSFile, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("cross-ns non-initial target = %s, want unknown", d.Outcome)
	}

	// Remapped subject without UIDMap -> Unknown.
	if d := CanRead(subNS, FileMeta{Path: "/f", Mode: 0o644, ACLKnown: true}, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("remapped subject without uid_map = %s, want unknown", d.Outcome)
	}

	// Remapped subject with UIDMap + GIDMap (including supplementary GID translation + unmapped UID -> OverflowID).
	remappedWithMaps := Subject{
		EffectiveUID:      50, // unmapped -> OverflowID
		EffectiveGID:      10,
		SupplementaryGIDs: []uint32{20},
		UserNamespace:     "user:[2]",
		InitialUserNS:     "user:[1]",
		UIDMap:            []IDMapping{{InsideID: 0, OutsideID: 100000, Length: 10}},
		GIDMap:            []IDMapping{{InsideID: 0, OutsideID: 200000, Length: 30}},
	}
	fGrp := FileMeta{
		Path:     "/f",
		Mode:     0o640,
		UID:      0,
		GID:      200020,
		ACLKnown: true,
	}
	if d := CanRead(remappedWithMaps, fGrp, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("remapped supplementary GID read = %+v", d)
	}

	// Remapped subject with UIDMap but WITHOUT GIDMap (gidMapUnknown branches):
	remappedNoGID := Subject{
		EffectiveUID:  0,
		UserNamespace: "user:[2]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 100000, Length: 10}},
	}
	// 1. Neither group nor other grants -> Deny
	fNoGrant := FileMeta{
		Path:     "/f",
		Mode:     0o600,
		UID:      0,
		GID:      0,
		ACLKnown: true,
		ACL: []ACLEntry{
			{Tag: ACLGroupObj, Perms: 0o0},
			{Tag: ACLGroup, ID: 500, Perms: 0o0},
			{Tag: ACLMask, Perms: 0o4},
			{Tag: ACLOther, Perms: 0o0},
		},
	}
	if d := CanRead(remappedNoGID, fNoGrant, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("gidMapUnknown neither grants = %s, want deny", d.Outcome)
	}
	// 2. Both group (all entries) and other grant -> Allow
	fBothGrant := FileMeta{
		Path:     "/f",
		Mode:     0o644,
		UID:      0,
		GID:      0,
		ACLKnown: true,
		ACL: []ACLEntry{
			{Tag: ACLGroupObj, Perms: 0o4},
			{Tag: ACLGroup, ID: 500, Perms: 0o4},
			{Tag: ACLMask, Perms: 0o4},
			{Tag: ACLOther, Perms: 0o4},
		},
	}
	if d := CanRead(remappedNoGID, fBothGrant, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("gidMapUnknown both grant = %s, want allow", d.Outcome)
	}
	// 3. Mixed (other grants, one ACL_GROUP denies) -> Unknown
	fMixed := FileMeta{
		Path:     "/f",
		Mode:     0o644,
		UID:      0,
		GID:      0,
		ACLKnown: true,
		ACL: []ACLEntry{
			{Tag: ACLGroupObj, Perms: 0o4},
			{Tag: ACLGroup, ID: 500, Perms: 0o0},
			{Tag: ACLMask, Perms: 0o4},
			{Tag: ACLOther, Perms: 0o4},
		},
	}
	if d := CanRead(remappedNoGID, fMixed, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("gidMapUnknown mixed = %s, want unknown", d.Outcome)
	}

	// CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH branches.
	hostCapOverride := Subject{
		EffectiveUID:  1000,
		CapEffective:  1 << CapDACOverride,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 0, Length: 65536}},
	}
	noExecFile := FileMeta{Path: "/f", Mode: 0o600, UID: 0, ACLKnown: true}
	if d := CanExecute(hostCapOverride, noExecFile, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("CAP_DAC_OVERRIDE exec on 0600 regular file = %s, want deny", d.Outcome)
	}
	unanchoredOverride := Subject{EffectiveUID: 1000, CapEffective: 1 << CapDACOverride}
	if d := CanRead(unanchoredOverride, noExecFile, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("unanchored CAP_DAC_OVERRIDE on denied file = %s, want unknown", d.Outcome)
	}
	hostCapReadSearch := Subject{
		EffectiveUID:  1000,
		CapEffective:  1 << CapDACReadSearch,
		UserNamespace: "user:[1]",
		InitialUserNS: "user:[1]",
		UIDMap:        []IDMapping{{InsideID: 0, OutsideID: 0, Length: 65536}},
	}
	if d := CanRead(hostCapReadSearch, noExecFile, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("CAP_DAC_READ_SEARCH read = %s, want allow", d.Outcome)
	}
	if d := CanWrite(hostCapReadSearch, noExecFile, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("CAP_DAC_READ_SEARCH write = %s, want deny", d.Outcome)
	}
	unanchoredReadSearch := Subject{EffectiveUID: 1000, CapEffective: 1 << CapDACReadSearch}
	if d := CanRead(unanchoredReadSearch, noExecFile, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("unanchored CAP_DAC_READ_SEARCH = %s, want unknown", d.Outcome)
	}

	// Owner ACL_USER_OBJ override, ExtendedACLPresent uncollected, ACL_USER deny via mask, ACL_GROUP_OBJ + ACL_GROUP union, ACL_OTHER.
	alice := Subject{EffectiveUID: 1000, EffectiveGID: 1000, SupplementaryGIDs: []uint32{2000}}
	ownerACL := FileMeta{
		Path:     "/f",
		Mode:     0o000,
		UID:      1000,
		ACLKnown: true,
		ACL: []ACLEntry{
			{Tag: ACLUserObj, Perms: 0o4, Default: true}, // ignored
			{Tag: ACLUserObj, Perms: 0o4},
		},
	}
	if d := CanRead(alice, ownerACL, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("owner ACLUserObj allow = %s", d.Outcome)
	}
	if d := CanWrite(alice, ownerACL, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("owner ACLUserObj deny = %s", d.Outcome)
	}
	if d := CanRead(alice, FileMeta{Path: "/f", Mode: 0o644, UID: 0, ACLKnown: false, ExtendedACLPresent: true}, []FileMeta{rootAnc}); d.Outcome != OutcomeUnknown || !strings.Contains(d.MissingEvidence[0], "extended_posix_acl_uncollected") {
		t.Fatalf("extended acl uncollected = %+v", d)
	}
	maskedUserDeny := FileMeta{
		Path:     "/f",
		Mode:     0o604,
		UID:      0,
		ACLKnown: true,
		ACL: []ACLEntry{
			{Tag: ACLUser, ID: 1000, Perms: 0o6},
			{Tag: ACLMask, Perms: 0o0},
			{Tag: ACLOther, Perms: 0o4},
		},
	}
	if d := CanRead(alice, maskedUserDeny, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("masked ACLUser deny must not fall through to other, got %s", d.Outcome)
	}
	groupUnionFile := FileMeta{
		Path:     "/f",
		Mode:     0o600,
		UID:      0,
		GID:      1000,
		ACLKnown: true,
		ACL: []ACLEntry{
			{Tag: ACLGroupObj, Perms: 0o4},
			{Tag: ACLGroup, ID: 2000, Perms: 0o2},
			{Tag: ACLMask, Perms: 0o6},
		},
	}
	if d := CanWrite(alice, groupUnionFile, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("ACLGroup union write = %s, want allow", d.Outcome)
	}
	if d := CanExecute(alice, groupUnionFile, []FileMeta{rootAnc}); d.Outcome != OutcomeDeny {
		t.Fatalf("ACLGroup union exec = %s, want deny", d.Outcome)
	}
	otherACL := FileMeta{
		Path:     "/f",
		Mode:     0o600,
		UID:      0,
		GID:      0,
		ACLKnown: true,
		ACL:      []ACLEntry{{Tag: ACLOther, Perms: 0o4}},
	}
	if d := CanRead(alice, otherACL, []FileMeta{rootAnc}); d.Outcome != OutcomeAllow {
		t.Fatalf("ACLOther read = %s, want allow", d.Outcome)
	}
}

func TestParseIDMapAndNonRootWritableAncestors(t *testing.T) {
	if m, err := ParseIDMapStrict("0 1000 10\n\n10 2000 5\n"); err != nil || len(m) != 2 {
		t.Fatalf("valid ParseIDMapStrict = (%v,%v)", m, err)
	}
	if m, err := ParseIDMapStrict("0 0 4294967295\n"); err != nil || len(m) != 1 || m[0].Length != 4294967295 {
		t.Fatalf("initial userns map ParseIDMapStrict = (%v,%v)", m, err)
	}
	badMaps := []string{
		"0 1000",
		"0 abc 10",
		"0 1000 0",
		"0 0 4294967296",
		"0 0 100abc",
		"0 0 +10",
		"-1 0 10",
		"4294967295 0 2",
		"0 4294967295 2",
		"0 1000 100\n50 2000 100",
	}
	for _, raw := range badMaps {
		if _, err := ParseIDMapStrict(raw); err == nil {
			t.Fatalf("ParseIDMapStrict(%q) expected error", raw)
		}
		if got := ParseIDMap(raw); got != nil {
			t.Fatalf("ParseIDMap(%q) expected nil, got %v", raw, got)
		}
	}

	ancs := []FileMeta{
		{Path: "/", IsDir: true, Mode: 0o755, UID: 0, GID: 0, ACLKnown: true},
		// Non-root group writable via ACLGroupObj
		{Path: "/g", IsDir: true, Mode: 0o755, UID: 0, GID: 100, ACLKnown: true, ACL: []ACLEntry{{Tag: ACLGroupObj, Perms: 0o7}, {Tag: ACLMask, Perms: 0o7}}},
		// World writable via ACLOther
		{Path: "/g/w", IsDir: true, Mode: 0o755, UID: 0, GID: 0, ACLKnown: true, ACL: []ACLEntry{{Tag: ACLOther, Perms: 0o7}}},
		// Named ACLUser writable (with Default entry skipped)
		{Path: "/g/w/u", IsDir: true, Mode: 0o755, UID: 0, GID: 0, ACLKnown: true, ACL: []ACLEntry{
			{Tag: ACLUser, ID: 1000, Perms: 0o7, Default: true},
			{Tag: ACLUser, ID: 1000, Perms: 0o7},
			{Tag: ACLMask, Perms: 0o7},
		}},
		// Safe root dir with unknown ACL -> sets hasUnknownACL=true
		{Path: "/g/w/u/unk", IsDir: true, Mode: 0o755, UID: 0, GID: 0, ACLKnown: false},
		// Root-owned sticky dir -> safe even with world-write and unknown ACL
		{Path: "/g/w/u/unk/sticky", IsDir: true, Mode: 0o1777, UID: 0, GID: 0, ACLKnown: false},
	}
	writable, unknownACL := NonRootWritableAncestorStatus("/g/w/u/unk/sticky/missing/target", ancs)
	if len(writable) != 3 || !unknownACL {
		t.Fatalf("NonRootWritableAncestorStatus = (%v, %v), want 3 writable and unknownACL=true", writable, unknownACL)
	}
}

func TestParsePOSIXACLXattrErrorsAndRoundTrip(t *testing.T) {
	if _, err := ParsePOSIXACLXattr([]byte{1, 2}, false); err == nil {
		t.Fatalf("short payload should fail")
	}
	badVer := make([]byte, 4)
	binary.LittleEndian.PutUint32(badVer, 99)
	if _, err := ParsePOSIXACLXattr(badVer, false); err == nil {
		t.Fatalf("unsupported version should fail")
	}
	badLen := make([]byte, 7)
	binary.LittleEndian.PutUint32(badLen, posixACLXattrVersion)
	if _, err := ParsePOSIXACLXattr(badLen, false); err == nil {
		t.Fatalf("misaligned body should fail")
	}
	tooMany := make([]byte, 4+(maxACLEntries+1)*8)
	binary.LittleEndian.PutUint32(tooMany, posixACLXattrVersion)
	if _, err := ParsePOSIXACLXattr(tooMany, false); err == nil {
		t.Fatalf("excessive ACL entries should fail")
	}
	badTag := make([]byte, 12)
	binary.LittleEndian.PutUint32(badTag[0:4], posixACLXattrVersion)
	binary.LittleEndian.PutUint16(badTag[4:6], 0x99)
	if _, err := ParsePOSIXACLXattr(badTag, false); err == nil {
		t.Fatalf("unknown ACL tag should fail")
	}

	all := []ACLEntry{
		{Tag: ACLUserObj, Perms: 0o7, Default: true},
		{Tag: ACLUser, ID: 1000, Perms: 0o5, Default: true},
		{Tag: ACLGroupObj, Perms: 0o5, Default: true},
		{Tag: ACLGroup, ID: 2000, Perms: 0o4, Default: true},
		{Tag: ACLMask, Perms: 0o5, Default: true},
		{Tag: ACLOther, Perms: 0o0, Default: true},
	}
	raw := EncodePOSIXACLXattr(all)
	got, err := ParsePOSIXACLXattr(raw, true)
	if err != nil || len(got) != len(all) {
		t.Fatalf("round-trip failed: got=%v err=%v", got, err)
	}
}
