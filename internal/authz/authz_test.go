package authz

import (
	"testing"
)

func TestEffectiveLinuxAuthorizationMatrix(t *testing.T) {
	dirRoot := FileMeta{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirEtc := FileMeta{Path: "/etc", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirPrivate := FileMeta{Path: "/etc/private", IsDir: true, Mode: 0o0700, UID: 0, GID: 0, ACLKnown: true}
	dirSticky := FileMeta{Path: "/tmp", IsDir: true, Mode: 0o1777, UID: 0, GID: 0, ACLKnown: true}

	alice := Subject{
		RealUID: 1000, EffectiveUID: 1000, SavedUID: 1000, FSUID: 1000, HasFSUID: true,
		RealGID: 1000, EffectiveGID: 1000, SavedGID: 1000, FSGID: 1000, HasFSGID: true,
		SupplementaryGIDs: []uint32{2000, 3000},
		UserNamespace:     "user:[4026531837]",
	}
	bob := Subject{
		RealUID: 1001, EffectiveUID: 1001, SavedUID: 1001, FSUID: 1001, HasFSUID: true,
		RealGID: 1001, EffectiveGID: 1001, SavedGID: 1001, FSGID: 1001, HasFSGID: true,
	}
	capDAC := Subject{
		RealUID: 0, EffectiveUID: 0, FSUID: 0, HasFSUID: true,
		UserNamespace: "user:[4026531837]",
		InitialUserNS: "user:[4026531837]",
		UIDMap:        ParseIDMap("0 0 4294967295\n"),
		CapEffective:  uint64(1) << CapDACOverride,
	}
	capReadSearch := Subject{
		RealUID: 1000, EffectiveUID: 1000, FSUID: 1000, HasFSUID: true,
		UserNamespace: "user:[4026531837]",
		InitialUserNS: "user:[4026531837]",
		UIDMap:        ParseIDMap("0 0 4294967295\n"),
		CapEffective:  uint64(1) << CapDACReadSearch,
	}
	rootDroppedCaps := Subject{
		RealUID: 0, EffectiveUID: 0, FSUID: 0, HasFSUID: true,
		CapEffective: 0, // root with all caps dropped does NOT bypass DAC!
	}

	// 1. Owner mode beats group/other even when group/other have MORE perms (POSIX semantics)
	ownerLocked := FileMeta{Path: "/etc/app.conf", Mode: 0o0064, UID: 1000, GID: 2000, ACLKnown: true}
	if d := CanRead(alice, ownerLocked, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("owner with 0064 must be denied read despite group=6 other=4, got %+v", d)
	}

	// 2. Parent directory traversal denial overrides world-readable file
	hiddenFile := FileMeta{Path: "/etc/private/secret.conf", Mode: 0o0644, UID: 0, GID: 0, ACLKnown: true}
	if d := CanRead(alice, hiddenFile, []FileMeta{dirRoot, dirEtc, dirPrivate}); d.Outcome != OutcomeDeny {
		t.Fatalf("0644 file under 0700 dir must be denied to non-root, got %+v", d)
	}

	// 3. Missing ancestor metadata produces Unknown (never false Allow!)
	if d := CanRead(alice, hiddenFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("missing /etc/private ancestor must produce Unknown, got %+v", d)
	}

	// 4. POSIX ACL named user allowed, then restricted by ACL_MASK
	aclFile := FileMeta{
		Path: "/etc/acl.conf", Mode: 0o0640, UID: 0, GID: 0, ACLKnown: true, ExtendedACLPresent: true,
		ACL: []ACLEntry{
			{Tag: ACLUser, ID: 1000, Perms: 0o6}, // rw-
			{Tag: ACLMask, Perms: 0o4},           // mask r-- -> effective for alice is r--
		},
	}
	if d := CanRead(alice, aclFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeAllow {
		t.Fatalf("ACL user:1000 rw masked by r-- must allow read, got %+v", d)
	}
	if d := CanWrite(alice, aclFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("ACL user:1000 rw masked by r-- must deny write, got %+v", d)
	}

	// 5. Uncollected extended ACL produces Unknown
	opaqueACL := FileMeta{Path: "/etc/opaque.conf", Mode: 0o0640, UID: 0, GID: 0, ACLKnown: false, ExtendedACLPresent: true}
	if d := CanRead(alice, opaqueACL, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("uncollected extended ACL must return Unknown, got %+v", d)
	}

	// 6. Group union across multiple supplementary groups + named ACL_GROUP
	multiGrpFile := FileMeta{
		Path: "/etc/multi.conf", Mode: 0o0600, UID: 0, GID: 2000, ACLKnown: true, ExtendedACLPresent: true,
		ACL: []ACLEntry{
			{Tag: ACLGroupObj, Perms: 0o4},
			{Tag: ACLGroup, ID: 3000, Perms: 0o2},
			{Tag: ACLMask, Perms: 0o6},
		},
	}
	if d := CanWrite(alice, multiGrpFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeAllow {
		t.Fatalf("union of supplementary groups 2000(r) + 3000(w) should allow write, got %+v", d)
	}

	// 7. CAP_DAC_OVERRIDE nuance: can read/write 0000 file, CANNOT execute 0600 regular file!
	noExecReg := FileMeta{Path: "/etc/script", Mode: 0o0600, UID: 1000, GID: 1000, ACLKnown: true}
	if d := CanWrite(capDAC, noExecReg, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeAllow {
		t.Fatalf("CAP_DAC_OVERRIDE must allow write on 0600, got %+v", d)
	}
	if d := CanExecute(capDAC, noExecReg, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("CAP_DAC_OVERRIDE must DENY exec when no 0111 bit is set on regular file, got %+v", d)
	}
	// Same-namespace non-root subject with CAP_DAC_READ_SEARCH
	hiddenFileSameNS := hiddenFile
	hiddenFileSameNS.OwnerUserNS = "user:[4026531837]"
	dirRootNS := dirRoot
	dirRootNS.OwnerUserNS = "user:[4026531837]"
	dirEtcNS := dirEtc
	dirEtcNS.OwnerUserNS = "user:[4026531837]"
	dirPrivNS := dirPrivate
	dirPrivNS.OwnerUserNS = "user:[4026531837]"
	if d := CanRead(capReadSearch, hiddenFileSameNS, []FileMeta{dirRootNS, dirEtcNS, dirPrivNS}); d.Outcome != OutcomeAllow {
		t.Fatalf("CAP_DAC_READ_SEARCH in matching userns must traverse dir and read 0644 file, got %+v", d)
	}
	if d := CanWrite(rootDroppedCaps, noExecReg, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("root with CapEffective=0 must NOT bypass DAC on uid 1000 file, got %+v", d)
	}

	// 8. Mount flags & immutable / append-only attributes override even CAP_DAC_OVERRIDE
	roFile := FileMeta{Path: "/etc/ro", Mode: 0o0666, UID: 0, GID: 0, ACLKnown: true, Mount: &MountInfo{Target: "/etc", ReadOnly: true}}
	if d := CanWrite(capDAC, roFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("read-only mount must deny write even with CAP_DAC_OVERRIDE, got %+v", d)
	}
	immFile := FileMeta{Path: "/etc/imm", Mode: 0o0666, UID: 0, GID: 0, ACLKnown: true, Immutable: true}
	if d := CanWrite(capDAC, immFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("immutable file must deny write even with CAP_DAC_OVERRIDE, got %+v", d)
	}
	appFile := FileMeta{Path: "/etc/app", Mode: 0o0666, UID: 0, GID: 0, ACLKnown: true, AppendOnly: true}
	if d := CanWrite(alice, appFile, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeConditional {
		t.Fatalf("append-only file should be Conditional write, got %+v", d)
	}

	// 9. Sticky bit unlink semantics
	if d := CanUnlinkInDir(bob, dirSticky, 1000, []FileMeta{dirRoot}); d.Outcome != OutcomeDeny {
		t.Fatalf("sticky /tmp must prevent bob from unlinking alice's file, got %+v", d)
	}
	if d := CanUnlinkInDir(alice, dirSticky, 1000, []FileMeta{dirRoot}); d.Outcome != OutcomeAllow {
		t.Fatalf("sticky /tmp must allow alice to unlink her own file, got %+v", d)
	}

	// 10. Enforcing MAC turns DAC Allow into Conditional
	macAlice := alice
	macAlice.MACSystem = "apparmor"
	macAlice.MACState = "enforcing"
	macAlice.MACLabel = "usr.sbin.nginx"
	worldRead := FileMeta{Path: "/etc/world", Mode: 0o0644, UID: 0, GID: 0, ACLKnown: true}
	if d := CanRead(macAlice, worldRead, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeConditional {
		t.Fatalf("enforcing AppArmor must produce Conditional instead of unconditional Allow, got %+v", d)
	}

	// 11. SUID + nosuid / noexec mount evaluation
	suidBin := FileMeta{Path: "/tmp/suid", Mode: 0o4755, UID: 0, GID: 0, ACLKnown: true, Mount: &MountInfo{Target: "/tmp", NoSUID: true}}
	ep := EvaluateExecPrivilege(alice, suidBin, []FileMeta{dirRoot, dirSticky})
	if !ep.Allowed || ep.ElevatesUID || len(ep.BlockedByMountFlags) == 0 {
		t.Fatalf("nosuid mount must block SUID elevation while allowing exec, got %+v", ep)
	}
	suidBinNoMount := FileMeta{Path: "/etc/suid", Mode: 0o4755, UID: 0, GID: 0, ACLKnown: true}
	ep2 := EvaluateExecPrivilege(alice, suidBinNoMount, []FileMeta{dirRoot, dirEtc})
	if !ep2.Allowed || !ep2.ElevatesUID || ep2.TargetUID != 0 {
		t.Fatalf("SUID binary without nosuid must report elevation to uid 0, got %+v", ep2)
	}

	// 12. User namespace UID map host-root check & NonRootWritableAncestor
	nsRoot := Subject{EffectiveUID: 0, FSUID: 0, HasFSUID: true, UIDMap: ParseIDMap("0 100000 65536\n")}
	if nsRoot.IsInitialNSRoot() {
		t.Fatal("userns UID 0 mapped to host 100000 must NOT be IsInitialNSRoot")
	}
	hostRoot := Subject{EffectiveUID: 0, FSUID: 0, HasFSUID: true, UIDMap: ParseIDMap("0 0 4294967295\n")}
	if !hostRoot.IsInitialNSRoot() {
		t.Fatal("UID 0 mapped to host 0 must be IsInitialNSRoot")
	}

	badParent := FileMeta{Path: "/opt/app", IsDir: true, Mode: 0o0777, UID: 0, GID: 0, ACLKnown: true}
	dirOpt := FileMeta{Path: "/opt", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	writableAnc := NonRootWritableAncestor("/opt/app/bin/svc", []FileMeta{dirRoot, dirOpt, badParent})
	if len(writableAnc) != 1 || writableAnc[0] != "/opt/app" {
		t.Fatalf("expected /opt/app writable ancestor, got %v", writableAnc)
	}
}
