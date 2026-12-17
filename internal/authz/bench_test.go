package authz

import "testing"

func BenchmarkAuthzCanWriteWithACLsAndAncestors(b *testing.B) {
	ancs := []FileMeta{
		{Path: "/", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true},
		{Path: "/etc", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true},
		{Path: "/etc/ssh", IsDir: true, Mode: 0o0755, UID: 0, GID: 0, ACLKnown: true},
	}
	target := FileMeta{
		Path: "/etc/ssh/sshd_config", Mode: 0o0640, UID: 0, GID: 0, ACLKnown: true, ExtendedACLPresent: true,
		ACL: []ACLEntry{
			{Tag: ACLUser, ID: 1000, Perms: 0o6},
			{Tag: ACLGroup, ID: 2000, Perms: 0o4},
			{Tag: ACLMask, Perms: 0o4},
		},
	}
	subj := Subject{
		RealUID: 1000, EffectiveUID: 1000, SavedUID: 1000, FSUID: 1000, HasFSUID: true,
		RealGID: 1000, EffectiveGID: 1000, SavedGID: 1000, FSGID: 1000, HasFSGID: true,
		SupplementaryGIDs: []uint32{2000, 3000},
		UserNamespace:     "user:[4026531837]",
		MountNamespace:    "mnt:[4026531840]",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d := CanWrite(subj, target, ancs)
		if d.Outcome != OutcomeDeny {
			b.Fatalf("unexpected outcome %s", d.Outcome)
		}
	}
}
