package darwin

import (
	"strings"
	"testing"
)

func uint32Ptr(v uint32) *uint32 { return &v }

func TestAccessOpHelpers(t *testing.T) {
	allOps := []struct {
		op       AccessOp
		valid    bool
		mutation bool
	}{
		{OpRead, true, false},
		{OpExecute, true, false},
		{OpWrite, true, true},
		{OpAppend, true, true},
		{OpDelete, true, true},
		{OpDeleteChild, true, true},
		{OpWriteAttr, true, true},
		{OpWriteExtAttr, true, true},
		{OpWriteSecurity, true, true},
		{OpChown, true, true},
		{AccessOp("bogus"), false, false},
	}
	for _, tc := range allOps {
		if tc.op.Valid() != tc.valid {
			t.Errorf("op %q Valid()=%v want %v", tc.op, tc.op.Valid(), tc.valid)
		}
		if tc.op.IsMutation() != tc.mutation {
			t.Errorf("op %q IsMutation()=%v want %v", tc.op, tc.op.IsMutation(), tc.mutation)
		}
	}
}

func TestPrincipalAndACEString(t *testing.T) {
	p := Principal{
		UID:               501,
		GID:               20,
		UUID:              "11111111-2222-3333-4444-555555555555",
		SupplementaryGIDs: []uint32{80, 12},
		GroupUUIDs:        []string{"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"},
		Entitlements:      []string{"com.apple.rootless.install"},
	}
	if p.IsRoot() {
		t.Fatal("expected non-root")
	}
	if !p.InGroup(20) || !p.InGroup(80) || p.InGroup(99) {
		t.Fatal("unexpected InGroup results")
	}
	if !p.HasGroupUUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee") || p.HasGroupUUID("") || p.HasGroupUUID("0000") {
		t.Fatal("unexpected HasGroupUUID results")
	}
	if !p.HasEntitlement("com.apple.rootless.install") || p.HasEntitlement("") || p.HasEntitlement("other") {
		t.Fatal("unexpected HasEntitlement results")
	}

	aces := []struct {
		ace  ACE
		want string
	}{
		{ACE{PrincipalUUID: EveryoneUUID, Allow: true, Perms: []AccessOp{OpRead}}, "uuid:" + EveryoneUUID + " allow read"},
		{ACE{PrincipalUID: uint32Ptr(501), Allow: false, Inherited: true, Perms: []AccessOp{OpDelete}}, "uid:501 deny delete,inherited"},
		{ACE{PrincipalGID: uint32Ptr(20), Allow: true, InheritOnly: true, Perms: []AccessOp{OpWrite}}, "gid:20 allow write,inherit_only"},
		{ACE{UnknownQualifier: true, Allow: false, Perms: []AccessOp{OpRead}}, "unknown deny read"},
		{ACE{Allow: true, Perms: []AccessOp{OpRead}}, "unspecified allow read"},
	}
	for _, tc := range aces {
		if got := tc.ace.String(); got != tc.want {
			t.Errorf("ACE.String()=%q want %q", got, tc.want)
		}
	}
}

func TestEvaluateMountAndBSDFlags(t *testing.T) {
	root := Principal{UID: 0, GID: 0}
	user := UnprivilegedUser(501, 20)

	t.Run("invalid op", func(t *testing.T) {
		d := Evaluate(root, FileMeta{Mode: 0o777, ACLKnown: true}, AccessOp("invalid"))
		if d.Outcome != Unknown || d.BlockedBy != "invalid_op" {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("read-only mount blocks mutation even for root", func(t *testing.T) {
		f := FileMeta{Mode: 0o777, MountFlags: MntReadOnly, ACLKnown: true}
		for _, op := range []AccessOp{OpWrite, OpAppend, OpDelete, OpDeleteChild, OpWriteAttr, OpWriteExtAttr, OpWriteSecurity, OpChown} {
			d := Evaluate(root, f, op)
			if d.Outcome != Deny || d.BlockedBy != "mount_rdonly" {
				t.Errorf("op %s: got %+v", op, d)
			}
		}
		if d := Evaluate(root, f, OpRead); d.Outcome != Allow {
			t.Errorf("read on ro mount should allow, got %+v", d)
		}
	})

	t.Run("noexec mount blocks file execute but allows dir search", func(t *testing.T) {
		file := FileMeta{Mode: 0o755, MountFlags: MntNoExec, ACLKnown: true}
		if d := Evaluate(root, file, OpExecute); d.Outcome != Deny || d.BlockedBy != "mount_noexec" {
			t.Fatalf("expected noexec deny, got %+v", d)
		}
		dir := FileMeta{Mode: 0o755, IsDir: true, MountFlags: MntNoExec, ACLKnown: true}
		if d := Evaluate(user, dir, OpExecute); d.Outcome != Allow {
			t.Fatalf("expected dir search allow on noexec, got %+v", d)
		}
	})

	t.Run("SF_IMMUTABLE and UF_IMMUTABLE block all mutations", func(t *testing.T) {
		for _, flag := range []uint32{FlagUFImmutable, FlagSFImmutable} {
			f := FileMeta{Mode: 0o777, BSDFlags: flag, ACLKnown: true}
			for _, op := range []AccessOp{OpWrite, OpAppend, OpDelete, OpChown, OpWriteSecurity} {
				d := Evaluate(root, f, op)
				if d.Outcome != Deny || !d.ImmutableBlocked || d.BlockedBy != "immutable" {
					t.Errorf("flag %#x op %s: got %+v", flag, op, d)
				}
			}
			if d := Evaluate(root, f, OpRead); d.Outcome != Allow {
				t.Errorf("read on immutable should allow, got %+v", d)
			}
		}
	})

	t.Run("SF_APPEND and UF_APPEND allow append but block write and delete", func(t *testing.T) {
		for _, flag := range []uint32{FlagUFAppend, FlagSFAppend} {
			f := FileMeta{Mode: 0o666, BSDFlags: flag, ACLKnown: true}
			if d := Evaluate(user, f, OpAppend); d.Outcome != Allow {
				t.Errorf("flag %#x append should allow, got %+v", flag, d)
			}
			for _, op := range []AccessOp{OpWrite, OpDelete, OpChown} {
				d := Evaluate(root, f, op)
				if d.Outcome != Deny || !d.ImmutableBlocked || d.BlockedBy != "append_only" {
					t.Errorf("flag %#x op %s: got %+v", flag, op, d)
				}
			}
		}
	})

	t.Run("SF_NOUNLINK blocks delete", func(t *testing.T) {
		f := FileMeta{Mode: 0o666, BSDFlags: FlagSFNoUnlink, ACLKnown: true}
		d := Evaluate(root, f, OpDelete)
		if d.Outcome != Deny || !d.ImmutableBlocked || d.BlockedBy != "sf_nounlink" {
			t.Fatalf("got %+v", d)
		}
		if d := Evaluate(root, f, OpWrite); d.Outcome != Allow {
			t.Fatalf("write should still allow under SF_NOUNLINK, got %+v", d)
		}
	})
}

func TestEvaluateSIPAndTCC(t *testing.T) {
	root := Principal{UID: 0, GID: 0}
	entitledRoot := Principal{
		UID:          0,
		GID:          0,
		CodeSigned:   true,
		Entitlements: []string{"com.apple.rootless.install"},
	}
	unsignedEntitled := Principal{
		UID:          0,
		GID:          0,
		CodeSigned:   false,
		Entitlements: []string{"com.apple.rootless.install"},
	}

	t.Run("SIP blocks unentitled root mutation", func(t *testing.T) {
		for _, f := range []FileMeta{
			{Mode: 0o755, SIPProtected: true, ACLKnown: true},
			{Mode: 0o755, BSDFlags: FlagSFRestricted, ACLKnown: true},
			{Mode: 0o755, BSDFlags: FlagUFRestricted, ACLKnown: true},
		} {
			d := Evaluate(root, f, OpWrite)
			if d.Outcome != Deny || !d.SIPRestricted || d.BlockedBy != "sip" {
				t.Errorf("unentitled root should be denied under SIP, got %+v", d)
			}
			// Unsigned binary claiming entitlement is still denied.
			if d := Evaluate(unsignedEntitled, f, OpWrite); d.Outcome != Deny || !d.SIPRestricted {
				t.Errorf("unsigned entitled root should be denied, got %+v", d)
			}
			// Signed + entitled root can mutate.
			if d := Evaluate(entitledRoot, f, OpWrite); d.Outcome != Allow {
				t.Errorf("signed entitled root should allow, got %+v", d)
			}
			// Read is allowed under SIP.
			if d := Evaluate(root, f, OpRead); d.Outcome != Allow {
				t.Errorf("read under SIP should allow, got %+v", d)
			}
		}
	})

	t.Run("SIP state unknown returns Conditional", func(t *testing.T) {
		f := FileMeta{Mode: 0o755, SIPProtected: true, SIPStateUnknown: true, ACLKnown: true}
		d := Evaluate(root, f, OpWrite)
		if d.Outcome != Conditional || !d.SIPRestricted || d.BlockedBy != "sip_unknown" {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("TCC protected without entitlement returns Conditional never false Allow", func(t *testing.T) {
		f := FileMeta{Mode: 0o644, UID: 501, GID: 20, TCCProtected: true, ACLKnown: true}
		user := UnprivilegedUser(501, 20)
		d := Evaluate(user, f, OpRead)
		if d.Outcome != Conditional || d.BlockedBy != "tcc" {
			t.Fatalf("expected Conditional under TCC, got %+v", d)
		}
		entitled := user
		entitled.CodeSigned = true
		entitled.Entitlements = []string{"com.apple.private.tcc.allow"}
		if d := Evaluate(entitled, f, OpRead); d.Outcome != Allow {
			t.Fatalf("expected Allow for TCC-entitled signed user, got %+v", d)
		}
	})
}

func TestEvaluateACLsAndPOSIXFallback(t *testing.T) {
	u501 := Principal{
		UID:               501,
		GID:               20,
		UUID:              "11111111-1111-1111-1111-111111111111",
		SupplementaryGIDs: []uint32{80},
		GroupUUIDs:        []string{"22222222-2222-2222-2222-222222222222", EveryoneUUID},
	}

	t.Run("ordered ACL evaluation skips InheritOnly and first match wins", func(t *testing.T) {
		f := FileMeta{
			Mode:     0o000,
			UID:      0,
			GID:      0,
			ACLKnown: true,
			ACL: []ACE{
				{PrincipalUID: uint32Ptr(501), Allow: false, InheritOnly: true, Perms: []AccessOp{OpRead}},
				{PrincipalUUID: "22222222-2222-2222-2222-222222222222", Allow: true, Perms: []AccessOp{OpRead}},
				{PrincipalUID: uint32Ptr(501), Allow: false, Perms: []AccessOp{OpRead}},
			},
		}
		d := Evaluate(u501, f, OpRead)
		if d.Outcome != Allow || d.MatchedACE == "" {
			t.Fatalf("expected first non-inherit-only Allow ACE to win, got %+v", d)
		}
	})

	t.Run("ACL deny overrides permissive POSIX", func(t *testing.T) {
		f := FileMeta{
			Mode:     0o777,
			UID:      501,
			GID:      20,
			ACLKnown: true,
			ACL: []ACE{
				{PrincipalGID: uint32Ptr(80), Allow: false, Perms: []AccessOp{OpWrite}},
			},
		}
		d := Evaluate(u501, f, OpWrite)
		if d.Outcome != Deny || d.BlockedBy != "acl_deny" {
			t.Fatalf("expected ACL deny, got %+v", d)
		}
	})

	t.Run("ACL everyone and user UUID match", func(t *testing.T) {
		f := FileMeta{
			Mode:     0o000,
			ACLKnown: true,
			ACL: []ACE{
				{PrincipalUUID: "11111111-1111-1111-1111-111111111111", Allow: true, Perms: []AccessOp{OpWrite}},
				{PrincipalUUID: EveryoneUUID, Allow: true, Perms: []AccessOp{OpRead}},
				{PrincipalUUID: "99999999-9999-9999-9999-999999999999", Allow: true, Perms: []AccessOp{OpExecute}},
				{Allow: true, Perms: []AccessOp{OpExecute}}, // unspecified principal matches nobody
			},
		}
		if d := Evaluate(u501, f, OpWrite); d.Outcome != Allow {
			t.Fatalf("expected user UUID allow, got %+v", d)
		}
		if d := Evaluate(u501, f, OpRead); d.Outcome != Allow {
			t.Fatalf("expected everyone allow, got %+v", d)
		}
		if d := Evaluate(u501, f, OpExecute); d.Outcome != Deny {
			t.Fatalf("expected deny when non-matching UUIDs/unspecified ACE, got %+v", d)
		}
	})

	t.Run("ACL unknown qualifier returns Unknown", func(t *testing.T) {
		f := FileMeta{
			Mode:     0o644,
			ACLKnown: true,
			ACL: []ACE{
				{UnknownQualifier: true, Allow: false, Perms: []AccessOp{OpRead}},
			},
		}
		d := Evaluate(u501, f, OpRead)
		if d.Outcome != Unknown || d.BlockedBy != "acl_unknown_qualifier" {
			t.Fatalf("expected Unknown on unresolved ACL qualifier, got %+v", d)
		}
	})

	t.Run("ACLKnown false turns POSIX deny into Unknown", func(t *testing.T) {
		f := FileMeta{Mode: 0o600, UID: 0, GID: 0, ACLKnown: false}
		d := Evaluate(u501, f, OpRead)
		if d.Outcome != Unknown || d.BlockedBy != "acl_unknown" {
			t.Fatalf("expected Unknown when ACLKnown=false and POSIX denies, got %+v", d)
		}
	})

	t.Run("POSIX owner/group/other/root/sticky semantics", func(t *testing.T) {
		root := Principal{UID: 0, GID: 0}
		// Root execute requires at least one exec bit on non-dir
		if d := Evaluate(root, FileMeta{Mode: 0o644, ACLKnown: true}, OpExecute); d.Outcome != Deny || d.BlockedBy != "posix_no_exec_bit" {
			t.Fatalf("root exec on 0644 should deny, got %+v", d)
		}
		if d := Evaluate(root, FileMeta{Mode: 0o645, ACLKnown: true}, OpExecute); d.Outcome != Allow {
			t.Fatalf("root exec on 0645 should allow, got %+v", d)
		}
		// Chown restricted to root
		if d := Evaluate(u501, FileMeta{Mode: 0o777, UID: 501, ACLKnown: true}, OpChown); d.Outcome != Deny || d.BlockedBy != "posix_chown_restricted" {
			t.Fatalf("non-root chown should deny, got %+v", d)
		}
		// WriteAttr / WriteSecurity restricted to owner
		if d := Evaluate(u501, FileMeta{Mode: 0o000, UID: 501, ACLKnown: true}, OpWriteSecurity); d.Outcome != Allow {
			t.Fatalf("owner writesecurity should allow, got %+v", d)
		}
		if d := Evaluate(u501, FileMeta{Mode: 0o777, UID: 0, ACLKnown: true}, OpWriteAttr); d.Outcome != Deny || d.BlockedBy != "posix_not_owner" {
			t.Fatalf("non-owner writeattr should deny, got %+v", d)
		}
		// Owner bits take precedence over group/other (even when more restrictive!)
		if d := Evaluate(u501, FileMeta{Mode: 0o077, UID: 501, GID: 20, ACLKnown: true}, OpRead); d.Outcome != Deny {
			t.Fatalf("owner 0077 should deny owner read, got %+v", d)
		}
		// Supplementary group bits match
		if d := Evaluate(u501, FileMeta{Mode: 0o640, UID: 0, GID: 80, ACLKnown: true}, OpRead); d.Outcome != Allow {
			t.Fatalf("supplementary group 80 should allow read on 0640, got %+v", d)
		}
		// Other bits
		if d := Evaluate(u501, FileMeta{Mode: 0o644, UID: 0, GID: 0, ACLKnown: true}, OpRead); d.Outcome != Allow {
			t.Fatalf("other read on 0644 should allow, got %+v", d)
		}
		if d := Evaluate(u501, FileMeta{Mode: 0o644, UID: 0, GID: 0, ACLKnown: true}, OpExecute); d.Outcome != Deny {
			t.Fatalf("other exec on 0644 should deny, got %+v", d)
		}
		// Sticky directory OpDeleteChild
		stickyDir := FileMeta{Mode: 0o1777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		if d := Evaluate(u501, stickyDir, OpDeleteChild); d.Outcome != Conditional || d.BlockedBy != "sticky_bit" {
			t.Fatalf("sticky dir with unknown child owner should be Conditional, got %+v", d)
		}
		stickyUnknownACL := stickyDir
		stickyUnknownACL.ACLKnown = false
		if d := Evaluate(u501, stickyUnknownACL, OpDeleteChild); d.Outcome != Unknown || d.BlockedBy != "acl_unknown" {
			t.Fatalf("sticky dir with unknown child owner & unknown ACL should be Unknown, got %+v", d)
		}
		stickyRootChild := stickyDir
		stickyRootChild.DeleteTargetUID = uint32Ptr(0)
		if d := Evaluate(u501, stickyRootChild, OpDeleteChild); d.Outcome != Deny || d.BlockedBy != "sticky_bit" {
			t.Fatalf("sticky dir deleting root child should Deny, got %+v", d)
		}
		stickyOwnChild := stickyDir
		stickyOwnChild.DeleteTargetUID = uint32Ptr(501)
		if d := Evaluate(u501, stickyOwnChild, OpDeleteChild); d.Outcome != Allow {
			t.Fatalf("sticky dir deleting own child should Allow, got %+v", d)
		}
		// Non-sticky writable dir
		nonSticky := FileMeta{Mode: 0o777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		if d := Evaluate(u501, nonSticky, OpDeleteChild); d.Outcome != Allow {
			t.Fatalf("non-sticky 0777 dir should Allow delete_child, got %+v", d)
		}
		// Read-only dir lacks write+exec for delete_child
		roDir := FileMeta{Mode: 0o755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		if d := Evaluate(u501, roDir, OpDeleteChild); d.Outcome != Deny {
			t.Fatalf("0755 dir should Deny non-owner delete_child, got %+v", d)
		}
	})
}

func TestParseDarwinACLText(t *testing.T) {
	input := `
# Comment line
0: group:everyone deny delete
1: user:root allow read,write,execute,append,delete,delete_child,writeattr,writeextattr,writesecurity,chown
2: group:wheel allow list,add_file,add_subdirectory,search,readattr,readextattr,readsecurity,inherited,file_inherit,directory_inherit,limit_inherit
3: group:staff allow read,write,inherit_only
4: group:admin allow read,only_inherit
5: uid:501 allow read,read
6: gid:20 deny write
7: uuid:11111111-2222-3333-4444-555555555555 allow write
8: 11111111-2222-3333-4444-555555555555 deny append
9: user:502 allow read
10: group:80 allow read
11: user:11111111-2222-3333-4444-555555555555 allow read
12: group:11111111-2222-3333-4444-555555555555 allow read
13: user:alice allow read
14: group:developers deny write
everyone allow read
`
	aces, err := ParseDarwinACLText(input)
	if err != nil {
		t.Fatalf("ParseDarwinACLText unexpected error: %v", err)
	}
	if len(aces) != 16 {
		t.Fatalf("got %d ACEs, want 16", len(aces))
	}
	if aces[0].PrincipalUUID != EveryoneUUID || aces[0].Allow {
		t.Errorf("ace[0] = %+v", aces[0])
	}
	if aces[1].PrincipalUID == nil || *aces[1].PrincipalUID != 0 || len(aces[1].Perms) != 10 {
		t.Errorf("ace[1] = %+v", aces[1])
	}
	if !aces[2].Inherited || aces[2].PrincipalGID == nil || *aces[2].PrincipalGID != WheelGID {
		t.Errorf("ace[2] = %+v", aces[2])
	}
	if !aces[3].InheritOnly || *aces[3].PrincipalGID != StaffGID {
		t.Errorf("ace[3] = %+v", aces[3])
	}
	if !aces[4].InheritOnly || *aces[4].PrincipalGID != AdminGID {
		t.Errorf("ace[4] = %+v", aces[4])
	}
	if len(aces[5].Perms) != 1 {
		t.Errorf("expected deduped perms on ace[5], got %+v", aces[5].Perms)
	}
	if !aces[13].UnknownQualifier || !aces[14].UnknownQualifier {
		t.Errorf("expected UnknownQualifier on symbolic names: %+v %+v", aces[13], aces[14])
	}

	errCases := []struct {
		name  string
		input string
	}{
		{"too large", strings.Repeat("a", MaxACLTextBytes+1)},
		{"too many entries", strings.Repeat("everyone allow read\n", MaxACECount+1)},
		{"wrong field count", "everyone allow"},
		{"invalid action", "everyone maybe read"},
		{"invalid principal no colon", "bob allow read"},
		{"unsupported qualifier", "role:admin allow read"},
		{"invalid uid", "uid:notanumber allow read"},
		{"invalid gid", "gid:-1 allow read"},
		{"invalid uuid", "uuid:not-a-uuid allow read"},
		{"invalid uuid bad hex", "uuid:11111111-2222-3333-4444-55555555555g allow read"},
		{"invalid uuid bad dash", "uuid:11111111X2222-3333-4444-555555555555 allow read"},
		{"empty perm token", "everyone allow read,"},
		{"unknown perm", "everyone allow fly"},
		{"only flags no perms", "everyone allow inherited,inherit_only"},
		{"too many perms", "everyone allow " + strings.Repeat("read,", MaxPermsPerACE+1) + "read"},
	}
	for _, tc := range errCases {
		if _, err := ParseDarwinACLText(tc.input); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}
}

func TestHighLevelHelpers(t *testing.T) {
	t.Run("NonAdminCanModify", func(t *testing.T) {
		rootFile := FileMeta{Path: "/etc/hosts", Mode: 0o644, UID: 0, GID: 0, ACLKnown: true}
		if d := NonAdminCanModify(rootFile); d.Outcome != Deny {
			t.Fatalf("root 0644 should Deny non-admin, got %+v", d)
		}
		worldWritable := FileMeta{Path: "/tmp/open", Mode: 0o666, UID: 0, GID: 0, ACLKnown: true}
		if d := NonAdminCanModify(worldWritable); d.Outcome != Allow {
			t.Fatalf("world writable should Allow non-admin, got %+v", d)
		}
		staffWritable := FileMeta{Path: "/opt/tool", Mode: 0o664, UID: 502, GID: StaffGID, ACLKnown: true}
		if d := NonAdminCanModify(staffWritable); d.Outcome != Allow {
			t.Fatalf("staff-writable should Allow non-admin, got %+v", d)
		}
		appendOnly := FileMeta{Path: "/var/log/a", Mode: 0o666, UID: 0, GID: 0, BSDFlags: FlagUFAppend, ACLKnown: true}
		if d := NonAdminCanModify(appendOnly); d.Outcome != Allow {
			t.Fatalf("append-only 0666 allows OpAppend by non-admin, got %+v", d)
		}
	})

	t.Run("NonAdminCanModifyPath", func(t *testing.T) {
		rootDir := FileMeta{Path: "/", Mode: 0o755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		lockedDir := FileMeta{Path: "/private/var/root", Mode: 0o700, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		writableDir := FileMeta{Path: "/Library/Scripts", Mode: 0o777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		stickyTmp := FileMeta{Path: "/tmp", Mode: 0o1777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		rootScript := FileMeta{Path: "/Library/Scripts/run.sh", Mode: 0o755, UID: 0, GID: 0, ACLKnown: true}
		sipScript := FileMeta{Path: "/System/run.sh", Mode: 0o755, UID: 0, GID: 0, SIPProtected: true, ACLKnown: true}

		// Blocked by non-traversable parent even if target is 0666
		if d := NonAdminCanModifyPath([]FileMeta{rootDir, lockedDir}, FileMeta{Path: "/private/var/root/f", Mode: 0o666, UID: 0, ACLKnown: true}); d.Outcome != Deny || d.BlockedBy != "parent_traversal" {
			t.Fatalf("locked parent should block traversal, got %+v", d)
		}
		// Writable non-sticky parent allows replacing root-owned 0755 file
		if d := NonAdminCanModifyPath([]FileMeta{rootDir, writableDir}, rootScript); d.Outcome != Allow {
			t.Fatalf("writable parent should allow replacement, got %+v", d)
		}
		// Sticky /tmp blocks replacing root-owned 0755 file
		if d := NonAdminCanModifyPath([]FileMeta{rootDir, stickyTmp}, rootScript); d.Outcome != Deny {
			t.Fatalf("sticky parent should block replacing root file, got %+v", d)
		}
		// SIP-protected child cannot be replaced even in writable dir
		if d := NonAdminCanModifyPath([]FileMeta{rootDir, writableDir}, sipScript); d.Outcome != Deny {
			t.Fatalf("SIP child should deny replacement, got %+v", d)
		}
		// Unknown ACL on parent traversal yields Unknown instead of Allow
		unknownParent := FileMeta{Path: "/secret", Mode: 0o700, UID: 0, GID: 0, IsDir: true, ACLKnown: false}
		if d := NonAdminCanModifyPath([]FileMeta{unknownParent}, FileMeta{Path: "/secret/f", Mode: 0o666, UID: 0, ACLKnown: true}); d.Outcome != Unknown {
			t.Fatalf("unknown parent traversal should yield Unknown, got %+v", d)
		}
		// Unknown traversal + writable second ancestor
		if d := NonAdminCanModifyPath([]FileMeta{unknownParent, writableDir}, rootScript); d.Outcome != Unknown {
			t.Fatalf("unknown traversal risk should cap replacement Allow to Unknown, got %+v", d)
		}
	})

	t.Run("NonAdminCanModifyAppBundle", func(t *testing.T) {
		safeBundle := FileMeta{Path: "/Applications/Safe.app", Mode: 0o755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
		safeExec := FileMeta{Path: "/Applications/Safe.app/Contents/MacOS/Safe", Mode: 0o755, UID: 0, GID: 0, ACLKnown: true}
		if d := NonAdminCanModifyAppBundle(safeBundle, safeExec); d.Outcome != Deny {
			t.Fatalf("safe bundle should Deny, got %+v", d)
		}

		writableBundle := FileMeta{Path: "/Applications/Open.app", Mode: 0o775, UID: 501, GID: StaffGID, IsDir: true, ACLKnown: true}
		if d := NonAdminCanModifyAppBundle(writableBundle, safeExec); d.Outcome != Allow {
			t.Fatalf("staff-writable bundle should Allow, got %+v", d)
		}

		writableExec := FileMeta{Path: "/Applications/Safe.app/Contents/MacOS/Safe", Mode: 0o777, UID: 0, GID: 0, ACLKnown: true}
		if d := NonAdminCanModifyAppBundle(safeBundle, writableExec); d.Outcome != Allow {
			t.Fatalf("world-writable exec should Allow, got %+v", d)
		}

		unknownExec := FileMeta{Path: "/Applications/Safe.app/Contents/MacOS/Safe", Mode: 0o755, UID: 0, GID: 0, ACLKnown: false}
		if d := NonAdminCanModifyAppBundle(safeBundle, unknownExec); d.Outcome != Unknown {
			t.Fatalf("unknown ACL exec should yield Unknown, got %+v", d)
		}
	})
}
