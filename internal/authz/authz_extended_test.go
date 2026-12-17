package authz

import (
	"testing"
)

func TestMissingUIDMapNeverClaimsInitialNSRoot(t *testing.T) {
	// Critical security invariant: UID 0 with empty UIDMap must NEVER return true for IsInitialNSRoot()!
	missingMapRoot := Subject{
		RealUID: 0, EffectiveUID: 0, SavedUID: 0, FSUID: 0, HasFSUID: true,
		UserNamespace: "user:[4026532999]",
	}
	if missingMapRoot.IsInitialNSRoot() {
		t.Fatal("CRITICAL: UID 0 with missing UIDMap must NOT be classified as IsInitialNSRoot()")
	}
	isRoot, outcome := missingMapRoot.InitialNSRootStatus()
	if isRoot || outcome != OutcomeUnknown {
		t.Fatalf("expected (false, OutcomeUnknown) for missing UIDMap, got (%v, %s)", isRoot, outcome)
	}

	// Remapped user namespace UID 0 -> outside 100000
	userNSRoot := Subject{
		EffectiveUID: 0, FSUID: 0, HasFSUID: true,
		UserNamespace: "user:[4026532555]",
		InitialUserNS: "user:[4026531837]",
		UIDMap:        ParseIDMap("0 100000 65536\n"),
		CapEffective:  uint64(1) << CapDACOverride,
	}
	if userNSRoot.IsInitialNSRoot() {
		t.Fatal("remapped userns root must not be IsInitialNSRoot()")
	}
	if !userNSRoot.InUserNamespaceRoot() {
		t.Fatal("remapped userns root must report InUserNamespaceRoot() == true")
	}

	// User-namespace CAP_DAC_OVERRIDE must NOT grant write access to a host-owned file!
	dirRoot := FileMeta{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirEtc := FileMeta{Path: "/etc", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	hostShadow := FileMeta{Path: "/etc/shadow", Mode: 0o0600, UID: 1000, GID: 0, ACLKnown: true} // OwnerUserNS == "" (initial NS)
	if d := CanWrite(userNSRoot, hostShadow, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("userns CAP_DAC_OVERRIDE must NOT bypass DAC on host resource, got %+v", d)
	}

	// Same userns CAP_DAC_OVERRIDE DOES apply to resources owned by the same userns!
	nsOwned := FileMeta{Path: "/etc/ns-file", Mode: 0o0600, UID: 1000, GID: 0, OwnerUserNS: "user:[4026532555]", ACLKnown: true}
	if d := CanWrite(userNSRoot, nsOwned, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeAllow {
		t.Fatalf("userns CAP_DAC_OVERRIDE should apply within its own userns, got %+v", d)
	}
}

func TestDefaultACLNotAppliedToExistingAndInheritance(t *testing.T) {
	dirRoot := FileMeta{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirApp := FileMeta{
		Path: "/app", IsDir: true, Mode: 0o0700, UID: 0, GID: 0, ACLKnown: true, ExtendedACLPresent: true,
		// Only a DEFAULT ACL gives uid 1000 rwx — this must NOT allow uid 1000 to access /app itself!
		ACL: []ACLEntry{
			{Tag: ACLUserObj, Perms: 0o7, Default: true},
			{Tag: ACLUser, ID: 1000, Perms: 0o7, Default: true},
			{Tag: ACLGroupObj, Perms: 0o5, Default: true},
			{Tag: ACLMask, Perms: 0o7, Default: true},
			{Tag: ACLOther, Perms: 0o0, Default: true},
		},
	}
	alice := Subject{EffectiveUID: 1000, FSUID: 1000, HasFSUID: true, EffectiveGID: 1000, FSGID: 1000, HasFSGID: true}
	if d := CanRead(alice, dirApp, []FileMeta{dirRoot}); d.Outcome != OutcomeDeny {
		t.Fatalf("default ACL on existing dir must NOT act as access ACL, got %+v", d)
	}

	// Now verify default ACL inheritance onto a newly created file with createMode 0666 and umask 0077
	// Per POSIX.1e: umask is ignored when default ACL exists; createMode 0666 intersects mask -> rw- (6).
	inherited, effMode := EffectiveNewObjectACL(dirApp, 0o666, 0o077)
	if len(inherited) != 5 {
		t.Fatalf("expected 5 inherited ACL entries, got %d", len(inherited))
	}
	if effMode != 0o660 {
		t.Fatalf("expected inherited mode 0660 (user=6, mask=6, other=0), got %04o", effMode)
	}
	newFile := FileMeta{
		Path: "/app/new.txt", Mode: effMode, UID: 0, GID: 0, ACLKnown: true, ExtendedACLPresent: true, ACL: inherited,
	}
	dirAppAccessible := FileMeta{Path: "/app", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	if d := CanWrite(alice, newFile, []FileMeta{dirRoot, dirAppAccessible}); d.Outcome != OutcomeAllow {
		t.Fatalf("inherited ACL user:1000 masked by rw- should allow write on newly created object, got %+v", d)
	}
	if d := CanExecute(alice, newFile, []FileMeta{dirRoot, dirAppAccessible}); d.Outcome != OutcomeDeny {
		t.Fatalf("inherited ACL masked by 0666 (rw-) must deny execute, got %+v", d)
	}
}

func TestDirectoryReplacementRenameAndMountNamespaces(t *testing.T) {
	dirRoot := FileMeta{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirWritable := FileMeta{Path: "/opt", IsDir: true, Mode: 0o0777, UID: 0, GID: 0, ACLKnown: true}
	dirNoSearch := FileMeta{Path: "/blind", IsDir: true, Mode: 0o0766, UID: 0, GID: 0, ACLKnown: true} // w without x for other
	dirAppend := FileMeta{Path: "/logs", IsDir: true, Mode: 0o0777, UID: 0, GID: 0, AppendOnly: true, ACLKnown: true}
	rootFile := FileMeta{Path: "/opt/config", Mode: 0o0600, UID: 0, GID: 0, ACLKnown: true}
	immFile := FileMeta{Path: "/opt/pinned", Mode: 0o0600, UID: 0, GID: 0, Immutable: true, ACLKnown: true}

	alice := Subject{
		EffectiveUID: 1000, FSUID: 1000, HasFSUID: true,
		EffectiveGID: 1000, FSGID: 1000, HasFSGID: true,
		MountNamespace: "mnt:[4026531840]",
	}

	// Content write is DENIED on 0600 root:root, yet directory entry replacement is ALLOWED in non-sticky 0777 /opt!
	if d := CanWrite(alice, rootFile, []FileMeta{dirRoot, dirWritable}); d.Outcome != OutcomeDeny {
		t.Fatalf("expected content write denied on 0600 root:root, got %+v", d)
	}
	if d := CanReplaceEntry(alice, dirWritable, rootFile, []FileMeta{dirRoot}); d.Outcome != OutcomeAllow {
		t.Fatalf("expected directory entry replacement allowed in 0777 non-sticky /opt, got %+v", d)
	}
	// Immutable target cannot be unlinked/replaced even in writable dir
	if d := CanReplaceEntry(alice, dirWritable, immFile, []FileMeta{dirRoot}); d.Outcome != OutcomeDeny {
		t.Fatalf("immutable file must deny directory replacement, got %+v", d)
	}
	// Write without execute (+x) on directory must DENY create and unlink
	if d := CanCreateInDir(alice, dirNoSearch, []FileMeta{dirRoot}); d.Outcome != OutcomeDeny {
		t.Fatalf("dir 0766 (no +x) must deny entry creation, got %+v", d)
	}
	// Append-only directory allows create, denies unlink!
	if d := CanCreateInDir(alice, dirAppend, []FileMeta{dirRoot}); d.Outcome != OutcomeAllow {
		t.Fatalf("append-only dir should allow creating new entries, got %+v", d)
	}
	if d := CanUnlinkInDir(alice, dirAppend, 1000, []FileMeta{dirRoot}); d.Outcome != OutcomeDeny {
		t.Fatalf("append-only dir must deny unlinking entries, got %+v", d)
	}
	// Cross-directory rename
	if d := CanRename(alice, dirWritable, 0, dirAppend, false, 0, []FileMeta{dirRoot}, []FileMeta{dirRoot}); d.Outcome != OutcomeAllow {
		t.Fatalf("rename from writable dir into append-only dir (non-existing dst) should allow, got %+v", d)
	}
	if d := CanRename(alice, dirAppend, 1000, dirWritable, false, 0, []FileMeta{dirRoot}, []FileMeta{dirRoot}); d.Outcome != OutcomeDeny {
		t.Fatalf("rename out of append-only dir must deny, got %+v", d)
	}

	// Mount namespace mismatch must NEVER apply mount flags from an unrelated namespace!
	otherNSMount := &MountInfo{Target: "/opt", Namespace: "mnt:[4026539999]", ReadOnly: true}
	crossNSFile := FileMeta{Path: "/opt/config", Mode: 0o0644, UID: 0, GID: 0, ACLKnown: true, Mount: otherNSMount}
	if d := CanWrite(alice, crossNSFile, []FileMeta{dirRoot, dirWritable}); d.Outcome != OutcomeUnknown {
		t.Fatalf("mount from unrelated mount namespace must yield Unknown, got %+v", d)
	}

	// Idmapped mount translates on-disk UID 0 -> mapped UID 1000 so alice owns it!
	idmapMount := &MountInfo{
		Target: "/mnt/shared", Namespace: "mnt:[4026531840]", IDMapped: true,
		IDMap: []IDMapping{{InsideID: 0, OutsideID: 1000, Length: 100}},
	}
	dirMnt := FileMeta{Path: "/mnt", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirShared := FileMeta{Path: "/mnt/shared", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	mappedFile := FileMeta{Path: "/mnt/shared/data", Mode: 0o0600, UID: 0, GID: 0, ACLKnown: true, Mount: idmapMount}
	if d := CanWrite(alice, mappedFile, []FileMeta{dirRoot, dirMnt, dirShared}); d.Outcome != OutcomeAllow {
		t.Fatalf("idmapped mount mapping 0->1000 should allow alice write, got %+v", d)
	}

	// Idmapped mount with missing map -> Unknown
	missingIDMap := FileMeta{Path: "/mnt/shared/data", Mode: 0o0600, UID: 0, GID: 0, ACLKnown: true, Mount: &MountInfo{Target: "/mnt/shared", IDMapped: true}}
	if d := CanWrite(alice, missingIDMap, []FileMeta{dirRoot, dirMnt, dirShared}); d.Outcome != OutcomeUnknown {
		t.Fatalf("idmapped mount with missing IDMap must yield Unknown, got %+v", d)
	}

	// Remote NFS mount yields Conditional rather than unconditional Allow
	nfsFile := FileMeta{Path: "/opt/nfs", Mode: 0o0666, UID: 0, GID: 0, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[4026531840]", Filesystem: "nfs4"}}
	if d := CanWrite(alice, nfsFile, []FileMeta{dirRoot, dirWritable}); d.Outcome != OutcomeConditional {
		t.Fatalf("NFS mount should yield Conditional, got %+v", d)
	}

	// nodev blocks device node access
	devNode := FileMeta{Path: "/opt/null", IsDevice: true, Mode: 0o0666, UID: 0, GID: 0, ACLKnown: true, Mount: &MountInfo{Target: "/opt", Namespace: "mnt:[4026531840]", NoDev: true}}
	if d := CanRead(alice, devNode, []FileMeta{dirRoot, dirWritable}); d.Outcome != OutcomeDeny {
		t.Fatalf("nodev mount must deny device node access, got %+v", d)
	}

	// Asymmetric missing mount namespace (mount has Namespace but subject has none) -> Unknown!
	noNSSubj := alice
	noNSSubj.MountNamespace = ""
	if d := CanWrite(noNSSubj, nfsFile, []FileMeta{dirRoot, dirWritable}); d.Outcome != OutcomeUnknown {
		t.Fatalf("missing subject mount namespace against scoped mount must yield Unknown, got %+v", d)
	}

	// Explicitly unknown MAC state must yield Conditional (never infer unconfined!)
	unkMAC := alice
	unkMAC.MACState = "unknown"
	plainFile := FileMeta{Path: "/opt/plain", Mode: 0o0666, UID: 0, GID: 0, ACLKnown: true}
	if d := CanWrite(unkMAC, plainFile, []FileMeta{dirRoot, dirWritable}); d.Outcome != OutcomeConditional {
		t.Fatalf("unknown MAC state must yield Conditional, got %+v", d)
	}
}

func TestPOSIXACLXattrRoundTripAndErrors(t *testing.T) {
	entries := []ACLEntry{
		{Tag: ACLUserObj, Perms: 0o6},
		{Tag: ACLUser, ID: 1000, Perms: 0o4},
		{Tag: ACLGroupObj, Perms: 0o4},
		{Tag: ACLGroup, ID: 2000, Perms: 0o6},
		{Tag: ACLMask, Perms: 0o4},
		{Tag: ACLOther, Perms: 0o0},
	}
	raw := EncodePOSIXACLXattr(entries)
	got, err := ParsePOSIXACLXattr(raw, false)
	if err != nil {
		t.Fatalf("ParsePOSIXACLXattr failed: %v", err)
	}
	if len(got) != len(entries) {
		t.Fatalf("expected %d entries, got %d", len(entries), len(got))
	}
	for i := range entries {
		if got[i] != entries[i] {
			t.Errorf("entry %d mismatch: got %+v want %+v", i, got[i], entries[i])
		}
	}
	if _, err := ParsePOSIXACLXattr([]byte{1, 2}, false); err == nil {
		t.Error("expected error on truncated xattr")
	}
	if _, err := ParsePOSIXACLXattr([]byte{99, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}, false); err == nil {
		t.Error("expected error on unsupported xattr version")
	}
}

func FuzzParsePOSIXACLXattr(f *testing.F) {
	f.Add(EncodePOSIXACLXattr([]ACLEntry{{Tag: ACLUserObj, Perms: 6}, {Tag: ACLOther, Perms: 4}}))
	f.Add([]byte{2, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParsePOSIXACLXattr(data, false)
	})
}

func TestFSGIDvsEGIDConservativeCapScopeUnknownACLAndStrictIDMap(t *testing.T) {
	// 1. FSGID differs from EGID: Linux VFS checks fsgid, NOT egid!
	sDiffGID := Subject{
		EffectiveUID: 1000, FSUID: 1000, HasFSUID: true,
		EffectiveGID: 2000, // EGID is group 2000 (file's group)
		FSGID:        3000, // FSGID is group 3000 (NOT file's group!)
		HasFSGID:     true,
	}
	if sDiffGID.InGroup(2000) {
		t.Fatal("CRITICAL: InGroup() must check FSGID (3000), not EGID (2000), when HasFSGID is true")
	}
	if !sDiffGID.InGroup(3000) {
		t.Fatal("InGroup() must match FSGID (3000)")
	}

	// 2. Empty namespace identifier with CAP_DAC_OVERRIDE MUST yield OutcomeUnknown (not Allow!)
	noNS := Subject{EffectiveUID: 0, FSUID: 0, HasFSUID: true, CapEffective: uint64(1) << CapDACOverride}
	if out := noNS.HasCapabilityForResource(CapDACOverride, ""); out != OutcomeUnknown {
		t.Fatalf("empty UserNamespace/UIDMap must yield OutcomeUnknown for capability scope, got %s", out)
	}

	// 3. Unknown ACL presence (ACLKnown=false, ExtendedACLPresent=false) MUST yield OutcomeUnknown for non-owner!
	dirRoot := FileMeta{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	unknownACL := FileMeta{Path: "/mystery", Mode: 0o0644, UID: 0, GID: 0, ACLKnown: false, ExtendedACLPresent: false}
	alice := Subject{EffectiveUID: 1000, FSUID: 1000, HasFSUID: true, EffectiveGID: 1000, FSGID: 1000, HasFSGID: true}
	if d := CanRead(alice, unknownACL, []FileMeta{dirRoot}); d.Outcome != OutcomeUnknown {
		t.Fatalf("unknown ACL presence must return OutcomeUnknown instead of falling back to mode bits, got %+v", d)
	}

	// 4. ParseIDMapStrict rejects overflow, zero length, and overlapping ranges
	if _, err := ParseIDMapStrict("0 0 0\n"); err == nil {
		t.Error("expected zero-length id_map rejected")
	}
	if _, err := ParseIDMapStrict("4294967290 0 100\n"); err == nil {
		t.Error("expected uint32 overflow id_map rejected")
	}
	if _, err := ParseIDMapStrict("0 1000 100\n50 2000 100\n"); err == nil {
		t.Error("expected overlapping inside range id_map rejected")
	}
}
