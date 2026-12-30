package netsec

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestEveryDeclaredCrossAssetControlHasEvaluationPath(t *testing.T) {
	env := Environment{GeneratedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}
	got := EvaluateCrossAssetControls(env)
	if len(got) != len(controlspec.CrossAssetControls) {
		t.Fatalf("declared %d controls, evaluated %d", len(controlspec.CrossAssetControls), len(got))
	}
	seen := map[string]bool{}
	for _, r := range got {
		seen[r.ControlID] = true
		if r.Status == "" {
			t.Fatalf("control %s produced empty status", r.ControlID)
		}
		if r.Status == domain.ControlError {
			t.Fatalf("control %s has no evaluation path", r.ControlID)
		}
	}
	for _, spec := range controlspec.CrossAssetControls {
		if !seen[spec.ID] {
			t.Fatalf("missing evaluation for %s", spec.ID)
		}
	}
}

func TestAbsenceOfFindingsIsNotCrossAssetPass(t *testing.T) {
	env := Environment{
		GeneratedAt: time.Now().UTC(),
		Assets:      []Asset{{ID: "n1", Class: AssetUnmanaged, Enrollment: EnrollmentUnverified}},
	}
	for _, r := range EvaluateCrossAssetControls(env) {
		if r.ControlID == "LASA-XNET-SEG-0004" && r.Status == domain.ControlPass {
			t.Fatal("guest isolation passed without evidence")
		}
		if r.ControlID == "LASA-XNET-VIS-0002" && r.Status == domain.ControlPass {
			t.Fatal("freshness passed without enrolled evidence")
		}
		if r.ControlID == "LASA-XNET-RANS-0001" && r.Status == domain.ControlPass {
			t.Fatal("backup control passed without verified relationships")
		}
	}
}

func TestGuestIsolationAndBackupControlsUseVerifiedEvidence(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	env := Environment{
		GeneratedAt: now,
		Assets: []Asset{
			{ID: "guest-1", Class: AssetUnmanaged, Enrollment: EnrollmentUnverified, Segments: []string{"guest"}},
			{ID: "srv-1", Class: AssetLinuxServer, Enrollment: EnrollmentEnrolled, Segments: []string{"server"}, Criticality: "critical", LastAssessed: now},
		},
		Segments: []NetworkSegment{
			{ID: "guest", Zone: "guest", Guest: true, Untrusted: true},
			{ID: "server", Zone: "server", Sensitive: true},
		},
		Connections: []ConnectionRecord{{
			ID: "c1", SourceAssetID: "guest-1", DestAssetID: "srv-1", State: ConnObserved,
		}},
		Relationships: []TrustRelationship{{
			ID: "b1", FromAssetID: "srv-1", ToAssetID: "nas-1", Type: "backup_target",
		}},
	}
	env.Assets = append(env.Assets, Asset{ID: "nas-1", Class: AssetNAS, Segments: []string{"server"}})
	env = policyFixture(t, env, "backup.immutable_or_isolated", false)
	got := map[string]domain.ControlStatus{}
	for _, r := range EvaluateCrossAssetControls(env) {
		got[r.ControlID] = r.Status
	}
	if got["LASA-XNET-SEG-0004"] != domain.ControlFail {
		t.Fatalf("guest isolation = %s", got["LASA-XNET-SEG-0004"])
	}
	if got["LASA-XNET-RANS-0001"] != domain.ControlFail {
		t.Fatalf("backup control = %s", got["LASA-XNET-RANS-0001"])
	}
	if got["LASA-XNET-VIS-0002"] != domain.ControlUnknown {
		t.Fatal("a policy signer must not authenticate host enrollment")
	}
	member := FleetMember("srv-1", AssetLinuxServer, now, now.Add(7*24*time.Hour))
	enrolled := Environment{Assets: []Asset{member}, GeneratedAt: now}
	got = statuses(enrolled)
	if got["LASA-XNET-VIS-0002"] != domain.ControlPass {
		t.Fatalf("freshness = %s", got["LASA-XNET-VIS-0002"])
	}
}

func TestAnalyzeSegmentationMatchesBidirectionalAdminPlaneUntrustedDst(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	env := Environment{
		GeneratedAt: now,
		Assets: []Asset{
			{ID: "mgmt-1", Class: AssetLinuxServer, Enrollment: EnrollmentEnrolled, Segments: []string{"mgmt"}},
			{ID: "guest-1", Class: AssetUnmanaged, Enrollment: EnrollmentUnverified, Segments: []string{"guest"}},
		},
		Segments: []NetworkSegment{
			{ID: "mgmt", Zone: "management", Sensitive: true},
			{ID: "guest", Zone: "guest", Guest: true, Untrusted: true},
		},
		Connections: []ConnectionRecord{{
			ID: "c-bi", SourceAssetID: "mgmt-1", DestAssetID: "guest-1",
			Direction: "bidirectional", IsAdminPlane: true, State: ConnObserved,
		}},
	}
	found := false
	for _, f := range AnalyzeSegmentation(&env) {
		if f.RuleID == "LASA-XNET-SEG-0002" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected LASA-XNET-SEG-0002 for bidirectional admin-plane connection reaching untrusted dst")
	}
}
