package darwin

import "testing"

func BenchmarkParseDarwinACLText(b *testing.B) {
	sample := "0: group:everyone deny delete\n1: user:root allow read,write,execute\n2: uid:501 allow read,append,inherited\n3: gid:20 deny write,inherit_only\n"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		aces, err := ParseDarwinACLText(sample)
		if err != nil || len(aces) != 4 {
			b.Fatalf("unexpected parse result: %d, %v", len(aces), err)
		}
	}
}

func BenchmarkEvaluateDarwinACL(b *testing.B) {
	aces, err := ParseDarwinACLText("0: group:everyone deny delete\n1: user:root allow read,write,execute\n2: uid:501 allow read,append\n3: gid:20 deny write\n")
	if err != nil {
		b.Fatal(err)
	}
	p := UnprivilegedUser(501, 20)
	meta := FileMeta{
		Mode:     0o644,
		UID:      0,
		GID:      0,
		ACLKnown: true,
		ACL:      aces,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d := Evaluate(p, meta, OpWrite)
		if d.Outcome != Deny {
			b.Fatalf("expected Deny, got %s", d.Outcome)
		}
	}
}
