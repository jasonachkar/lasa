package darwin

import "testing"

func FuzzParseDarwinACL(f *testing.F) {
	seeds := []string{
		"",
		"# comment",
		"0: group:everyone deny delete",
		"1: user:root allow read,write,execute",
		"2: uid:501 allow read,append,inherited",
		"3: gid:20 deny write,inherit_only",
		"4: uuid:11111111-2222-3333-4444-555555555555 allow delete_child,chown",
		"user:unknown allow read",
		"malformed",
		"uid:9999999999999999 allow read",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		aces, err := ParseDarwinACLText(input)
		if err != nil {
			return
		}
		if len(aces) > MaxACECount {
			t.Fatalf("exceeded MaxACECount: %d", len(aces))
		}
		p := UnprivilegedUser(501, 20)
		meta := FileMeta{
			Mode:     0o644,
			UID:      0,
			GID:      0,
			ACLKnown: true,
			ACL:      aces,
		}
		for _, op := range []AccessOp{OpRead, OpWrite, OpExecute, OpDelete} {
			d := Evaluate(p, meta, op)
			switch d.Outcome {
			case Allow, Deny, Conditional, Unknown:
			default:
				t.Fatalf("invalid outcome %q", d.Outcome)
			}
		}
	})
}
