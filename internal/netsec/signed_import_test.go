package netsec

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

func TestSignedNetworkImportTrustAndObservationQuality(t *testing.T) {
	now, g, k, r := deviceFixture(t)
	raw, err := json.Marshal(NetworkGrants{Schema: NetworkGrantsSchema, Devices: []DeviceGrant{g}})
	if err != nil {
		t.Fatal(err)
	}
	store := evidence.TrustStore{Keys: []evidence.PublicKeyRecord{k.Record}}
	p, err := ParseImportPolicy(raw, store)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func() []byte { return signedDevice(t, k, []domain.EvidenceRecord{r}, now) }
	for _, confidence := range []domain.EvidenceConfidence{domain.ConfidenceLow, domain.ConfidenceUnknown} {
		r.Confidence = confidence
		if _, err = p.verify(envelope(), now); err == nil {
			t.Errorf("treated %q confidence as verified", confidence)
		}
	}
	r.Confidence = domain.ConfidenceHigh
	future := k.Record
	future.CreatedAt = now.Add(time.Hour)
	if _, err = VerifyDeviceEvidence(envelope(), g, evidence.TrustStore{Keys: []evidence.PublicKeyRecord{future}}, now); err == nil {
		t.Error("accepted signature before key creation")
	}
	revoked := k.Record
	revoked.Revoked = true
	duplicates := evidence.TrustStore{Keys: []evidence.PublicKeyRecord{k.Record, revoked}}
	if _, err = VerifyDeviceEvidence(envelope(), g, duplicates, now); err == nil {
		t.Error("accepted ambiguous revocation")
	}
	if _, err = ParseImportPolicy(raw, duplicates); err == nil {
		t.Error("accepted ambiguous key store")
	}
	imp, err := p.verify(envelope(), now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(imp)
	if err != nil {
		t.Fatal(err)
	}
	var replay TopologyImport
	if err = json.Unmarshal(data, &replay); err != nil {
		t.Fatal(err)
	}
	env, err := CombineNetworkInputs(nil, []TopologyImport{replay}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, dr := range env.DeviceResults {
		if dr.Status != domain.ControlUnknown {
			t.Error("receipts survived serialization")
		}
	}
	if _, err = CombineNetworkInputs(nil, []TopologyImport{imp, imp}, now); err == nil {
		t.Error("accepted duplicate signed device")
	}
}

func FuzzSignedNetworkImport(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.evidence-envelope/v1"}`))
	f.Add([]byte(`{"payload_type":"lasa_network_policy","host_id":"a","payload_type":"lasa_device_observations"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxDeviceBundleBytes {
			t.Skip()
		}
		var p ImportPolicy
		if _, err := p.verify(raw, time.Unix(1, 0)); err == nil {
			t.Fatal("accepted an envelope without a grant")
		}
	})
}
