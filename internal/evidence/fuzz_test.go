package evidence

import (
	"encoding/json"
	"testing"
)

func FuzzCanonicalJSON(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":2}`))
	f.Add([]byte(`{"m":{"z":"1","a":"2"},"n":[3,1,2]}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var node any
		if err := json.Unmarshal(raw, &node); err != nil {
			return
		}
		c1, err := CanonicalJSON(node)
		if err != nil {
			return
		}
		var again any
		if err := json.Unmarshal(c1, &again); err != nil {
			t.Fatalf("canonical output not valid JSON: %v", err)
		}
		c2, err := CanonicalJSON(again)
		if err != nil {
			t.Fatal(err)
		}
		if string(c1) != string(c2) {
			t.Fatalf("canonicalization not idempotent:\n%s\n%s", c1, c2)
		}
	})
}

func FuzzVerifyEnvelopeMalformed(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.evidence-envelope/v1","payload_type":"remediation_journal","algorithm":"ed25519","key_id":"x","payload_digest":"aa","signature":"00","payload":{}}`))
	f.Add([]byte(`{"schema":"nope"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var env Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return
		}
		_ = VerifyEnvelope(env, PayloadJournal, TrustStore{Schema: "lasa.evidence-trust-store/v1"})
	})
}
