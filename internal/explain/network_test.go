package explain_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/explain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

// signedAsset runs a value through the real offline-evidence verification.
func signedAsset(t *testing.T, class netsec.AssetClass, key string, boolean *bool, count *uint32) netsec.Asset {
	t.Helper()
	now := fixtureTime
	pair, err := evidence.GenerateKeyPair("fixture", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	grant := netsec.DeviceGrant{AssetID: "device-1", Class: class, ResourceID: "device-1", CollectorID: "lab", Scope: "approved", KeyID: pair.Record.KeyID, Keys: []string{key}, ValidFrom: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour)}
	record := domain.EvidenceRecord{ID: "e1", AssetID: "device-1", ResourceID: "device-1", CollectorID: "lab", Key: key, Boolean: boolean, Count: count, Source: domain.SourceSignedImport, Verification: domain.Verified, Integrity: domain.Verified, AuthorizationScope: "approved", CollectedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Confidence: domain.ConfidenceHigh}
	envelope, err := evidence.SignPayload(pair, netsec.DeviceEvidencePayload, netsec.DeviceEvidenceBundle{Schema: netsec.DeviceEvidenceSchema, Class: class, Records: []domain.EvidenceRecord{record}}, "device-1", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	asset, err := netsec.VerifyDeviceEvidence(raw, grant, evidence.TrustStore{Keys: []evidence.PublicKeyRecord{pair.Record}}, now)
	if err != nil {
		t.Fatal(err)
	}
	return asset
}

func explainDevice(t *testing.T, asset netsec.Asset, id string) (netsec.DeviceControlResult, explain.Detail) {
	t.Helper()
	env := netsec.Environment{GeneratedAt: fixtureTime, Assets: []netsec.Asset{asset}, DeviceResults: netsec.AssessDeviceControlsAt(asset, fixtureTime)}
	n := explain.NewNetwork(env, netsec.ExportOptions{Interactive: true})
	for i, r := range env.DeviceResults {
		if r.ControlID == id {
			d, ok := n.Device(i)
			if !ok {
				t.Fatalf("%s: no explanation", id)
			}
			return r, d
		}
	}
	t.Fatalf("%s: evaluator returned no result", id)
	return netsec.DeviceControlResult{}, explain.Detail{}
}

func TestEveryDeviceControlHasAnExplanation(t *testing.T) {
	for _, spec := range controlspec.NetworkDeviceControls {
		class := netsec.AssetClass(spec.DeviceClass)
		seen := map[domain.ControlStatus]bool{}
		for _, fixtureValue := range []string{"true", "false", "0", "3", ""} {
			var asset netsec.Asset
			switch {
			case fixtureValue == "":
				asset = netsec.Asset{ID: "device-1", Class: class}
			case spec.Eval == controlspec.EvalBool && (fixtureValue == "true" || fixtureValue == "false"):
				asset = signedAsset(t, class, spec.EvidenceKey, new(fixtureValue == "true"), nil)
			case spec.Eval != controlspec.EvalBool && (fixtureValue == "0" || fixtureValue == "3"):
				count := uint32(0)
				if fixtureValue == "3" {
					count = 3
				}
				asset = signedAsset(t, class, spec.EvidenceKey, nil, &count)
			default:
				continue
			}
			result, detail := explainDevice(t, asset, spec.ID)
			seen[result.Status] = true
			for _, gap := range detailGaps(detail, result.Status) {
				t.Errorf("%s %s: %s", spec.ID, result.Status, gap)
			}
			if result.Status == domain.ControlFail && !strings.Contains(detail.Lead, spec.EvidenceKey+" = "+fixtureValue) {
				t.Errorf("%s: lead does not state the observed value: %q", spec.ID, detail.Lead)
			}
		}
		for _, status := range []domain.ControlStatus{domain.ControlPass, domain.ControlFail, domain.ControlUnknown} {
			if !seen[status] {
				t.Errorf("%s: no %s fixture", spec.ID, status)
			}
		}
	}
}

func TestEveryCrossAssetControlHasAnExplanation(t *testing.T) {
	// Missing evidence comes from the real evaluator. Pass and fail results are
	// constructed here to exercise presentation of a recorded verdict.
	empty := netsec.Environment{GeneratedAt: fixtureTime}
	recorded := netsec.EvaluateCrossAssetControls(empty)
	if len(recorded) != len(controlspec.CrossAssetControls) {
		t.Fatalf("evaluator returned %d results for %d controls", len(recorded), len(controlspec.CrossAssetControls))
	}
	for _, status := range []domain.ControlStatus{"", domain.ControlPass, domain.ControlFail} {
		env := empty
		env.CrossAssetResults = append([]netsec.CrossAssetResult(nil), recorded...)
		for i := range env.CrossAssetResults {
			if status != "" {
				env.CrossAssetResults[i].Status = status
			}
		}
		n := explain.NewNetwork(env, netsec.ExportOptions{Interactive: true})
		for i, r := range env.CrossAssetResults {
			d, ok := n.Cross(i)
			if !ok {
				t.Fatalf("%s: no explanation", r.ControlID)
			}
			for _, gap := range detailGaps(d, r.Status) {
				// A topology failure is confirmed by reviewing policy, not by a command.
				t.Errorf("%s %s: %s", r.ControlID, r.Status, gap)
			}
		}
	}
}

type link struct {
	state     netsec.ConnectionState
	isolation netsec.EvidenceState
	signed    bool
}

// guestToManagement builds LASA-XNET-SEG-0002 input through the signed
// topology import.
func guestToManagement(t *testing.T, l link) netsec.Environment {
	t.Helper()
	now := fixtureTime
	imp := netsec.TopologyImport{
		Source: "lab_authorized_export", CollectedAt: now, Scope: "isolated-lab", Schema: netsec.NetworkReportSchema, ExpiresAt: now.Add(time.Hour),
		Segments: []netsec.NetworkSegment{{ID: "seg-guest", Zone: "guest", Guest: true, Untrusted: true}, {ID: "seg-mgmt", Zone: "management", Sensitive: true}},
		Assets: []netsec.Asset{
			{ID: "visitor-1", Class: netsec.AssetIoTDevice, Segments: []string{"seg-guest"}},
			{ID: "rtr-1", Class: netsec.AssetRouter, Segments: []string{"seg-mgmt"}},
		},
		Connections: []netsec.ConnectionRecord{{ID: "c1", Kind: netsec.ConnHostToRouter, SourceAssetID: "visitor-1", DestAssetID: "rtr-1", Service: "ssh", DestPort: 22, IsAdminPlane: true, State: l.state, Isolation: l.isolation, ObservedAt: now}},
	}
	if l.signed {
		c := &imp.Connections[0]
		c.Evidence = &domain.EvidenceRecord{ID: "e-c1", Source: domain.SourceSignedImport, CollectorID: imp.Source, AssetID: c.SourceAssetID, ResourceID: c.ID, Key: "boundary.connection", Boolean: new(true), CollectedAt: now, ExpiresAt: imp.ExpiresAt, Verification: domain.Verified, Integrity: domain.Verified, Confidence: domain.ConfidenceHigh, AuthorizationScope: imp.Scope}
	}
	pair, err := evidence.GenerateKeyPair("fixture", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	grant := netsec.TopologyGrant{Scope: imp.Scope, CollectorID: imp.Source, KeyID: pair.Record.KeyID, ValidFrom: now.Add(-time.Hour), ExpiresAt: imp.ExpiresAt, AssetIDs: []string{"visitor-1", "rtr-1"}}
	envelope, err := evidence.SignPayload(pair, netsec.TopologyPayload, imp, imp.Scope, now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := netsec.VerifyTopologyImport(raw, grant, evidence.TrustStore{Keys: []evidence.PublicKeyRecord{pair.Record}}, now)
	if err != nil {
		t.Fatal(err)
	}
	return netsec.CombineOfflineReports(nil, []netsec.TopologyImport{signed}, now)
}

func crossDetail(t *testing.T, env netsec.Environment, id string) (domain.ControlStatus, explain.Detail) {
	t.Helper()
	n := explain.NewNetwork(env, netsec.ExportOptions{Interactive: true})
	for i, r := range env.CrossAssetResults {
		if r.ControlID == id {
			d, ok := n.Cross(i)
			if !ok {
				t.Fatal("no explanation")
			}
			return r.Status, d
		}
	}
	t.Fatalf("%s not evaluated", id)
	return "", explain.Detail{}
}

func edgeStates(g explain.Graph) []string {
	var out []string
	for _, e := range g.Edges {
		out = append(out, string(e.State)+" "+e.Verb)
	}
	return out
}

func TestGuestToManagementRelationships(t *testing.T) {
	for _, tc := range []struct {
		name string
		link link
		edge string
	}{
		{"confirmed", link{netsec.ConnObserved, netsec.EvUnknown, true}, "observed can reach"},
		{"blocked", link{netsec.ConnBlockedByPolicy, netsec.EvVerifiedStrong, true}, "blocked is blocked from"},
		{"unverified", link{netsec.ConnObserved, netsec.EvUnknown, false}, "unknown may connect to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, d := crossDetail(t, guestToManagement(t, tc.link), "LASA-XNET-SEG-0002")
			states := edgeStates(d.Graph)
			if len(states) != 1 || states[0] != tc.edge {
				t.Fatalf("status %s edges %v, want %q", status, states, tc.edge)
			}
			if !tc.link.signed && (status == domain.ControlPass || status == domain.ControlFail) {
				t.Fatalf("unsigned topology decided the control: %s", status)
			}
			if tc.name == "blocked" && status == domain.ControlFail {
				t.Fatal("a blocked relationship failed the control")
			}
		})
	}
}

func TestRouterManagementEvidenceStates(t *testing.T) {
	const id, key = "LASA-NET-RTR-0003", "dev.mgmt.wan_exposed"
	verified := signedAsset(t, netsec.AssetRouter, key, new(true), nil)
	_, configured := explainDevice(t, verified, id)

	stale := verified
	stale.Stale = true
	staleResult, staleDetail := explainDevice(t, stale, id)

	passive := netsec.Asset{ID: "device-1", Class: netsec.AssetRouter, EvidenceSource: "passive_neighbor"}
	passiveResult, passiveDetail := explainDevice(t, passive, id)

	if staleResult.Status != domain.ControlUnknown || passiveResult.Status != domain.ControlUnknown {
		t.Fatalf("stale=%s passive=%s", staleResult.Status, passiveResult.Status)
	}
	if !strings.Contains(configured.Risk.Unknowns[0].Missing, "reachability") {
		t.Fatalf("configured WAN management must keep reachability open: %+v", configured.Risk.Unknowns)
	}
	leads := []string{configured.Lead, staleDetail.Lead, passiveDetail.Lead}
	for i := range leads {
		for j := i + 1; j < len(leads); j++ {
			if leads[i] == leads[j] {
				t.Fatalf("different evidence produced the same explanation: %q", leads[i])
			}
		}
	}
	for _, e := range passiveDetail.Graph.Edges {
		if e.State == explain.EdgeObserved || e.State == explain.EdgeDerived {
			t.Fatalf("passive inventory produced a factual edge: %+v", e)
		}
	}
}
