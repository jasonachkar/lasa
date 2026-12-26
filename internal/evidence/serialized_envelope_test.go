package evidence

import (
	"encoding/json"
	"testing"
	"time"
)

func TestVerifyIndentedEvidenceDoesNotNormalizeChangedContent(t *testing.T) {
	now := time.Now().UTC()
	kp, err := GenerateKeyPair("fixture", now)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]string{"state": "enabled", "scope": "a b"}
	original, err := SignPayload(kp, PayloadSnapshotManifest, payload, "local", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	trust := TrustStore{Keys: []PublicKeyRecord{kp.Record}}
	b, err := json.MarshalIndent(original, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var got Envelope
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if vr := VerifyEnvelope(got, PayloadSnapshotManifest, trust); !vr.Trusted {
		t.Errorf("serialized envelope did not verify: %s", vr.Detail)
	}
	for _, invalid := range []string{
		`{"scope":"ab","state":"enabled"}`,
		`{"scope":"a b","state":"disabled","state":"enabled"}`,
		`{"scope":"a b","state":"enabled"}{}`,
		`{"scope":"a b","state":"disabled"}`, `{}`, `{`,
	} {
		got.Payload = json.RawMessage(invalid)
		if VerifyEnvelope(got, PayloadSnapshotManifest, trust).Trusted {
			t.Error("accepted malformed or changed signed data")
		}
	}
}
