package netsec

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

func statuses(env Environment) map[string]domain.ControlStatus {
	m := map[string]domain.ControlStatus{}
	for _, r := range EvaluateCrossAssetControls(env) {
		m[r.ControlID] = r.Status
	}
	return m
}
func TestCrossAssetDoesNotTrustDeclaredCoverageOrClaimedFreshness(t *testing.T) {
	now := time.Now().UTC()
	env := Environment{GeneratedAt: now, Segments: []NetworkSegment{{ID: "inside", Sensitive: true}, {ID: "guest", Guest: true}}, Assets: []Asset{
		{ID: "server", Class: AssetLinuxServer, Segments: []string{"inside"}, Enrollment: EnrollmentEnrolled, LastObserved: now},
		{ID: "guest", Class: AssetPrinter, Segments: []string{"guest"}, Enrollment: EnrollmentImported}},
		Connections:   []ConnectionRecord{{ID: "a", Kind: ConnHostToStorage, SourceAssetID: "guest", DestAssetID: "server", State: ConnBlockedByPolicy, TransportSecurity: EvVerifiedStrong, EndpointAuth: EvVerifiedStrong, Authorization: EvVerifiedStrong, Isolation: EvVerifiedStrong}},
		Relationships: []TrustRelationship{{ID: "b", FromAssetID: "server", ToAssetID: "guest", Type: "backup_target", Evidence: &domain.EvidenceRecord{Verification: domain.Verified, Boolean: new(true)}}}}
	for id, status := range statuses(env) {
		if status == domain.ControlPass || status == domain.ControlNotApplicable {
			t.Errorf("%s trusted unauthenticated data as %s", id, status)
		}
	}
	env.Assets[0].Class = AssetPrinter
	env.Segments = env.Segments[:1]
	for id, status := range statuses(env) {
		if status == domain.ControlNotApplicable {
			t.Errorf("%s ruled out applicability from a partial inventory", id)
		}
	}
}
func TestListeningPortDoesNotEstablishCleartext(t *testing.T) {
	s := domain.Snapshot{Host: domain.Host{ID: "fixture", OS: "linux"}, Completed: time.Now().UTC(), Sockets: []domain.Socket{{Protocol: "tcp", Port: 80, Address: "0.0.0.0", State: "LISTEN"}}}
	env := BuildLocalPassiveEnvironment(s, s.Completed)
	for _, c := range env.Connections {
		if c.TransportSecurity == EvVerifiedWeak {
			t.Error("port alone proved cleartext")
		}
	}
	for _, f := range env.SegmentationFindings {
		if f.RuleID == "LASA-XNET-EXP-0001" {
			t.Error("possible listener was described as an observed unencrypted connection")
		}
	}
}

func policyFixture(t *testing.T, env Environment, backupKey string, immutable bool) Environment {
	t.Helper()
	now := env.GeneratedAt
	kp, err := evidence.GenerateKeyPair("fixture", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	g := TopologyGrant{Scope: "lab", CollectorID: "policy", ValidFrom: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), KeyID: kp.Record.KeyID}
	imp := TopologyImport{Schema: NetworkReportSchema, Scope: g.Scope, Source: g.CollectorID, CollectedAt: now, ExpiresAt: g.ExpiresAt, Assets: env.Assets, Segments: env.Segments, Connections: env.Connections, Relationships: env.Relationships, Coverage: &PolicyCoverage{Inventory: true, Segments: true, Connections: true, Backups: true}}
	for _, a := range env.Assets {
		g.AssetIDs = append(g.AssetIDs, a.ID)
	}
	rec := func(asset, resource, key string, value bool) *domain.EvidenceRecord {
		return &domain.EvidenceRecord{ID: "e-" + resource, AssetID: asset, ResourceID: resource, Key: key, Boolean: &value, AuthorizationScope: g.Scope, CollectedAt: now, ExpiresAt: g.ExpiresAt, CollectorID: g.CollectorID, Verification: domain.Verified, Integrity: domain.Verified, Confidence: domain.ConfidenceHigh, Source: domain.SourceSignedImport}
	}
	for i := range imp.Connections {
		c := &imp.Connections[i]
		c.Evidence = rec(c.SourceAssetID, c.ID, "boundary.connection", true)
		c.ObservedAt = now
	}
	for i := range imp.Relationships {
		r := &imp.Relationships[i]
		r.Evidence = rec(r.FromAssetID, r.ID, backupKey, immutable)
		r.ObservedAt = now
	}
	envelope, err := evidence.SignPayload(kp, TopologyPayload, imp, g.Scope, now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := VerifyTopologyImport(raw, g, evidence.TrustStore{Keys: []evidence.PublicKeyRecord{kp.Record}}, now)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := CombineNetworkInputs(nil, []TopologyImport{signed}, now)
	if err != nil {
		t.Fatal(err)
	}
	return checked
}

func TestExplicitVerifiedCoverageAndSourceSeparation(t *testing.T) {
	now := time.Now().UTC()
	fixture := Environment{GeneratedAt: now, Segments: []NetworkSegment{{ID: "lan", Sensitive: true}, {ID: "guest", Guest: true}},
		Assets: []Asset{{ID: "a", StableHostID: "host1", Class: AssetLinuxServer, Segments: []string{"lan"}}, {ID: "b", StableHostID: "host2", Class: AssetNAS, Segments: []string{"lan"}}, {ID: "guest", StableHostID: "host3", Class: AssetVirtualMachine, Segments: []string{"guest"}}},
		Connections: []ConnectionRecord{
			{ID: "deny", SourceAssetID: "guest", DestAssetID: "a", Direction: "outbound", Kind: ConnHostToHost, State: ConnBlockedByPolicy, Isolation: EvVerifiedStrong, IsAdminPlane: true},
			{ID: "storage", Kind: ConnHostToStorage, SourceAssetID: "a", DestAssetID: "b", State: ConnObserved, TransportSecurity: EvVerifiedStrong, EndpointAuth: EvVerifiedStrong, Authorization: EvVerifiedStrong, Isolation: EvVerifiedStrong}},
		Relationships: []TrustRelationship{{ID: "backup", FromAssetID: "a", ToAssetID: "b", Type: "backup_target"}}}
	signed := policyFixture(t, fixture, "backup.immutable_or_isolated", true)
	for id, status := range statuses(signed) {
		want := domain.ControlPass
		switch id {
		case "LASA-XNET-VIS-0002":
			want = domain.ControlUnknown
		case "LASA-XNET-TRUST-0003", "LASA-XNET-EXP-0001":
			want = domain.ControlNotApplicable
		}
		if status != want {
			t.Errorf("%s = %v, want %v", id, status, want)
		}
	}
	for _, change := range []func(*Environment){
		func(e *Environment) { e.GeneratedAt = now.Add(time.Hour) },
		func(e *Environment) { e.Truncated = true },
		func(e *Environment) { e.Assets = e.Assets[:1] },
		func(e *Environment) { e.Connections = e.Connections[:1] },
		func(e *Environment) { e.Segments = nil },
	} {
		v := signed
		change(&v)
		for id, status := range statuses(v) {
			if status == domain.ControlPass || status == domain.ControlNotApplicable {
				t.Errorf("%s inherited coverage", id)
			}
		}
	}
	generic := policyFixture(t, fixture, "boundary.relationship", true)
	if statuses(generic)["LASA-XNET-RANS-0001"] != domain.ControlUnknown {
		t.Error("a backup destination proved immutability")
	}
	other := fixture.Connections[1]
	other.ID = "second"
	other.Authorization = EvUnknown
	fixture.Connections = append(fixture.Connections, other)
	if statuses(policyFixture(t, fixture, "boundary.relationship", true))["LASA-XNET-TRUST-0002"] != domain.ControlUnknown {
		t.Error("another secure connection masked missing authorization")
	}
	fixture.Connections[2].Authorization = EvVerifiedWeak
	if statuses(policyFixture(t, fixture, "boundary.relationship", true))["LASA-XNET-TRUST-0002"] != domain.ControlFail {
		t.Error("verified weak storage authorization ignored")
	}
}
