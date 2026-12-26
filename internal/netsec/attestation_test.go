package netsec

import (
	"encoding/json"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"testing"
	"time"
)

func deviceFixture(t *testing.T) (time.Time, DeviceGrant, *evidence.KeyPair, domain.EvidenceRecord) {
	t.Helper()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	pair, err := evidence.GenerateKeyPair("test lab", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	grant := DeviceGrant{AssetID: "router-1", Class: AssetRouter, ResourceID: "router-1", CollectorID: "lab", Scope: "approved", KeyID: pair.Record.KeyID, Keys: []string{"dev.mgmt.wan_exposed", "dev.nat.unreviewed_port_forwards"}, ValidFrom: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour)}
	record := domain.EvidenceRecord{ID: "e1", AssetID: grant.AssetID, ResourceID: grant.ResourceID, CollectorID: grant.CollectorID, Key: grant.Keys[0], Boolean: new(false), Source: domain.SourceSignedImport, Verification: domain.Verified, Integrity: domain.Verified, AuthorizationScope: grant.Scope, CollectedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Confidence: domain.ConfidenceHigh}
	return now, grant, pair, record
}
func signedDevice(t *testing.T, kp *evidence.KeyPair, records []domain.EvidenceRecord, now time.Time) []byte {
	t.Helper()
	env, err := evidence.SignPayload(kp, DeviceEvidencePayload, DeviceEvidenceBundle{Schema: DeviceEvidenceSchema, Class: AssetRouter, Records: records}, "router-1", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func deviceStatus(t *testing.T, a Asset, now time.Time, id string) DeviceControlResult {
	t.Helper()
	for _, r := range AssessDeviceControlsAt(a, now) {
		if r.ControlID == id {
			return r
		}
	}
	t.Fatal("missing device control")
	return DeviceControlResult{}
}
func TestSignedEvidenceTrustBoundaryAndFreshness(t *testing.T) {
	now, g, kp, r := deviceFixture(t)
	trust := evidence.TrustStore{Keys: []evidence.PublicKeyRecord{kp.Record}}
	raw := signedDevice(t, kp, []domain.EvidenceRecord{r}, now)
	const id = "LASA-NET-RTR-0003"
	a, err := VerifyDeviceEvidence(raw, g, trust, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := deviceStatus(t, a, now, id); got.Status != domain.ControlPass || len(got.EvidenceIDs) != 1 || got.EvidenceIDs[0] != "e1" {
		t.Fatalf("validated evidence did not pass: %+v", got)
	}
	if got := deviceStatus(t, a, r.ExpiresAt, id); got.Status != domain.ControlUnknown || got.ReasonCode != domain.ReasonStaleEvidence {
		t.Fatal("expiration was not rechecked")
	}
	for name, mutate := range map[string]func(*Asset){
		"revoked":     func(a *Asset) { a.Enrollment = EnrollmentRevoked },
		"cross-asset": func(a *Asset) { a.ID = "router-2" },
		"tampered":    func(a *Asset) { a.Evidence[0].Boolean = new(true) },
		"wrong scope": func(a *Asset) { a.Evidence[0].AuthorizationScope = "unexpected" },
		"partial":     func(a *Asset) { a.Evidence[0].Verification = domain.Partial },
		"integrity":   func(a *Asset) { a.Evidence[0].Integrity = domain.Unverified },
	} {
		t.Run(name, func(t *testing.T) {
			copy, err := VerifyDeviceEvidence(raw, g, trust, now)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&copy)
			if deviceStatus(t, copy, now, id).Status != domain.ControlUnknown {
				t.Fatal("trusted compromised evidence")
			}
		})
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var replay Asset
	if err = json.Unmarshal(b, &replay); err != nil {
		t.Fatal(err)
	}
	if deviceStatus(t, replay, now, id).Status != domain.ControlUnknown {
		t.Fatal("serialized claims forged proof")
	}
	r.Boolean = new(true)
	a, err = VerifyDeviceEvidence(signedDevice(t, kp, []domain.EvidenceRecord{r}, now), g, trust, now)
	if err != nil || deviceStatus(t, a, now, id).Status != domain.ControlFail {
		t.Fatal("verified violation not detected", err)
	}
	r2 := r
	r2.ID = "e2"
	r2.Boolean = new(false)
	for _, records := range [][]domain.EvidenceRecord{{r, r2}, {r2, r}} {
		a, err = VerifyDeviceEvidence(signedDevice(t, kp, records, now), g, trust, now)
		if err != nil {
			t.Fatal(err)
		}
		if got := deviceStatus(t, a, now, id); got.Status != domain.ControlUnknown || got.ReasonCode != domain.ReasonConflictingEvidence {
			t.Fatal("conflicting evidence not preserved")
		}
	}
}
func TestVerifiedImportRejectsWrongGrantAndType(t *testing.T) {
	now, g, kp, record := deviceFixture(t)
	trust := evidence.TrustStore{Keys: []evidence.PublicKeyRecord{kp.Record}}
	raw := signedDevice(t, kp, []domain.EvidenceRecord{record}, now)
	for _, mutate := range []func(*DeviceGrant){
		func(g *DeviceGrant) { g.Revoked = true }, func(g *DeviceGrant) { g.KeyID = "other" }, func(g *DeviceGrant) { g.Keys = nil }, func(g *DeviceGrant) { g.ResourceID = "other" }, func(g *DeviceGrant) { g.AssetID = "other" }, func(g *DeviceGrant) { g.Scope = "other" }, func(g *DeviceGrant) { g.ExpiresAt = now }, func(g *DeviceGrant) { g.Class = AssetNAS },
	} {
		bad := g
		mutate(&bad)
		if _, err := VerifyDeviceEvidence(raw, bad, trust, now); err == nil {
			t.Error("accepted mismatched authorization")
		}
	}
	for _, mutate := range []func(*domain.EvidenceRecord){
		func(r *domain.EvidenceRecord) { r.Key = "not.registered" },
		func(r *domain.EvidenceRecord) { r.Count = new(uint32(1)) },
		func(r *domain.EvidenceRecord) { r.Boolean = nil },
		func(r *domain.EvidenceRecord) { r.CollectedAt = now.Add(time.Second) },
		func(r *domain.EvidenceRecord) { r.ExpiresAt = now },
		func(r *domain.EvidenceRecord) { r.Verification = domain.Partial },
		func(r *domain.EvidenceRecord) { r.AssetID = "another" },
		func(r *domain.EvidenceRecord) { r.Source = domain.SourceAssertion },
	} {
		bad := record
		mutate(&bad)
		if _, err := VerifyDeviceEvidence(signedDevice(t, kp, []domain.EvidenceRecord{bad}, now), g, trust, now); err == nil {
			t.Error("accepted mismatched signed record")
		}
	}
	if _, err := VerifyDeviceEvidence(raw, g, evidence.TrustStore{}, now); err == nil {
		t.Error("unknown signing key trusted")
	}
	trust.Keys[0].Revoked = true
	if _, err := VerifyDeviceEvidence(raw, g, trust, now); err == nil {
		t.Error("revoked signing key trusted")
	}
}
