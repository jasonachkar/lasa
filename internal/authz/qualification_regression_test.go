package authz

import "testing"

func TestQualificationAuthzRegressions(t *testing.T) {
	dirRoot := FileMeta{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	dirEtc := FileMeta{Path: "/etc", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true}
	shadow := FileMeta{Path: "/etc/shadow", Mode: 0o0600, UID: 0, GID: 0, ACLKnown: true}

	// 1. Non-root UID=1000 in verified initial userns with CAP_DAC_OVERRIDE MUST allow read/write.
	nonRootCap := Subject{
		RealUID: 1000, EffectiveUID: 1000, FSUID: 1000, HasFSUID: true,
		UserNamespace: "user:[4026531837]",
		InitialUserNS: "user:[4026531837]",
		UIDMap:        ParseIDMap("0 0 4294967295\n"),
		CapEffective:  uint64(1) << CapDACOverride,
	}
	if d := CanWrite(nonRootCap, shadow, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeAllow {
		t.Fatalf("non-root subject in initial userns with CAP_DAC_OVERRIDE must be Allow, got %+v", d)
	}

	// 2. Subject holding CAP_DAC_OVERRIDE with unknown userns scope MUST yield OutcomeUnknown (not Deny) when DAC denies.
	unkCap := Subject{
		RealUID: 1000, EffectiveUID: 1000, FSUID: 1000, HasFSUID: true,
		CapEffective: uint64(1) << CapDACOverride,
	}
	if d := CanWrite(unkCap, shadow, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeUnknown {
		t.Fatalf("CAP_DAC_OVERRIDE with unknown userns scope must yield Unknown when DAC denies, got %+v", d)
	}

	// 3. Remapped userns root (0 -> 100000) targeting host UID 0 0600 file MUST be Deny (never falsely match owner UID 0!).
	remappedRoot := Subject{
		RealUID: 0, EffectiveUID: 0, FSUID: 0, HasFSUID: true,
		UserNamespace: "user:[4026532999]",
		InitialUserNS: "user:[4026531837]",
		UIDMap:        ParseIDMap("0 100000 65536\n"),
		GIDMap:        ParseIDMap("0 100000 65536\n"),
	}
	if d := CanWrite(remappedRoot, shadow, []FileMeta{dirRoot, dirEtc}); d.Outcome != OutcomeDeny {
		t.Fatalf("remapped userns UID 0 must NOT match host owner UID 0, got %+v", d)
	}

	// 4. NonRootWritableAncestorStatus detects non-root owner, non-root group write, non-root ACL, and unknown ACL.
	nonRootOwnerDir := FileMeta{Path: "/opt", IsDir: true, Mode: 0o0700, UID: 1000, GID: 1000, ACLKnown: true}
	if w, _ := NonRootWritableAncestorStatus("/opt/svc", []FileMeta{dirRoot, nonRootOwnerDir}); len(w) != 1 || w[0] != "/opt" {
		t.Fatalf("expected non-root-owned /opt to be flagged unsafe, got %v", w)
	}
	nonRootGrpDir := FileMeta{Path: "/opt", IsDir: true, Mode: 0o0775, UID: 0, GID: 1000, ACLKnown: true}
	if w, _ := NonRootWritableAncestorStatus("/opt/svc", []FileMeta{dirRoot, nonRootGrpDir}); len(w) != 1 || w[0] != "/opt" {
		t.Fatalf("expected non-root group-writable /opt to be flagged unsafe, got %v", w)
	}
	unkACLDir := FileMeta{Path: "/opt", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: false}
	if w, unk := NonRootWritableAncestorStatus("/opt/svc", []FileMeta{dirRoot, unkACLDir}); len(w) != 0 || !unk {
		t.Fatalf("expected unverified ACL on /opt to report hasUnknownACL=true, got writable=%v unk=%v", w, unk)
	}
}
