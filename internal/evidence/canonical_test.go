package evidence

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCanonicalJSONDeterminism(t *testing.T) {
	type sample struct {
		Z string            `json:"z"`
		A int               `json:"a"`
		M map[string]string `json:"m"`
	}
	v := sample{Z: "zeta", A: 2, M: map[string]string{"b": "2", "a": "1"}}
	d1, raw1, err := CanonicalDigest(v)
	if err != nil {
		t.Fatal(err)
	}
	d2, raw2, err := CanonicalDigest(v)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 || !bytes.Equal(raw1, raw2) {
		t.Fatalf("canonical digest not deterministic: %s vs %s\n%s\n%s", d1, d2, raw1, raw2)
	}
	if !bytes.Contains(raw1, []byte(`"a":2`)) || !bytes.Contains(raw1, []byte(`"a":"1"`)) {
		t.Fatalf("expected sorted keys in canonical JSON, got %s", raw1)
	}
	// Pretty-printed equivalent must canonicalize to the same digest.
	pretty, _ := json.MarshalIndent(v, "", "  ")
	var decoded any
	if err := json.Unmarshal(pretty, &decoded); err != nil {
		t.Fatal(err)
	}
	d3, _, err := CanonicalDigest(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if d3 != d1 {
		t.Fatalf("pretty-printed equivalent changed canonical digest: %s vs %s", d1, d3)
	}
}

func TestDomainSeparatedDigest(t *testing.T) {
	a := DomainSeparatedDigest(PayloadJournal, "abc")
	b := DomainSeparatedDigest(PayloadRollback, "abc")
	if a == "" || a == b || len(a) != 64 {
		t.Fatalf("domain separation failed: journal=%q rollback=%q", a, b)
	}
}
