package netsec

import (
	"github.com/jasonachkar/lasa/internal/domain"
	"testing"
	"time"
)

func TestOfflineImportCannotAuthorizeItself(t *testing.T) {
	now := time.Now().UTC()
	raw := []byte(`{"schema":"lasa.network.report/v1","source":"verified","assets":[{"id":"r","class":"router","enrollment":"enrolled","assessment_capable":true,"classification_state":"verified","model":"unproven","device_evidence":{"dev.mgmt.wan_exposed":"false","dev.firmware.supported":"yes","dev.admin.default_credentials_disabled":"text"}}],"connections":[{"id":"c","source_asset_id":"r","dest_asset_id":"n","state":"blocked_by_policy","isolation":"verified_strong"}],"relationships":[{"id":"b","from_asset_id":"r","to_asset_id":"n","type":"managed_by","mitigated":true}]}`)
	imp, err := ParseTopologyImport(raw)
	if err != nil {
		t.Fatal(err)
	}
	env := CombineOfflineReports(nil, []TopologyImport{imp}, now)
	if a := env.Assets[0]; a.Enrollment == EnrollmentEnrolled || a.AssessmentCapable || a.ClassificationState == ClassVerified || a.Model != "" {
		t.Error("self-declared authorization, classification or model was trusted")
	}
	if len(env.DeviceResults) == 0 {
		t.Fatal("missing assessments")
	}
	for _, d := range env.DeviceResults {
		if d.Status != domain.ControlUnknown {
			t.Errorf("%s accepted an untrusted claim as %s", d.ControlID, d.Status)
		}
	}
	if env.Connections[0].State == ConnBlockedByPolicy || env.Connections[0].Isolation == EvVerifiedStrong || env.Relationships[0].Mitigated {
		t.Error("imported claims became verified boundary protection")
	}
}
func TestTopologyStrictContract(t *testing.T) {
	for _, body := range []string{
		`{"source":"x","schema":"unsupported"}`,
		`{"source":"x","schema":"lasa.network.report/v1","verified":true}`,
		`{"source":"x","source":"y","schema":"lasa.network.report/v1"}`,
		`{"source":"x","schema":"lasa.network.report/v1","assets":[{"id":"1","class":"router"},{"id":"1","class":"nas"}]}`,
		`{"source":"x","schema":"lasa.network.report/v1","assets":[{"id":"1","class":"router","device_evidence":{"dev.mgmt.wan_exposed":"false"},"evidence":[{"key":"dev.mgmt.wan_exposed","value":"not boolean"}]}]}`,
	} {
		if _, err := ParseTopologyImport([]byte(body)); err == nil {
			t.Error("malformed or unsupported topology accepted")
		}
	}
}
func TestUnverifiedLegacyEvidenceNeverProducesAMeasuredControl(t *testing.T) {
	for _, v := range []string{"", "false", "true", "garbage", "configured", "0", "-1"} {
		a := Asset{ID: "r", Class: AssetRouter, DeviceEvidence: map[string]string{"dev.mgmt.wan_exposed": v, "dev.nat.unreviewed_port_forwards": v}, Enrollment: EnrollmentEnrolled, EvidenceSource: "read_only_api"}
		for _, r := range AssessDeviceControls(a) {
			if r.Status != domain.ControlUnknown {
				t.Errorf("untrusted value yielded %s for %s", r.Status, r.ControlID)
			}
		}
	}
}
