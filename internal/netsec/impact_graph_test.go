package netsec

import (
	"context"
	"testing"
	"time"
)

func TestImpactKeepsStrongerAlternativePath(t *testing.T) {
	env := Environment{
		GeneratedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC),
		Assets: []Asset{
			{ID: "src", Class: AssetLinuxServer, Enrollment: EnrollmentEnrolled},
			{ID: "mid", Class: AssetLinuxServer, Enrollment: EnrollmentEnrolled},
			{ID: "dst", Class: AssetNAS, Enrollment: EnrollmentEnrolled},
		},
		Relationships: []TrustRelationship{
			{ID: "r-protected", FromAssetID: "src", ToAssetID: "dst", Type: "protected_by"},
			{ID: "r-hop", FromAssetID: "src", ToAssetID: "mid", Type: "depends_on"},
			{ID: "r-strong", FromAssetID: "mid", ToAssetID: "dst", Type: "managed_by"},
		},
	}
	rep, err := AnalyzeCompromiseImpact(env, "src", ImpactOptions{MaxDepth: 4, MaxAssets: 20})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ImpactTier{}
	for _, a := range rep.Affected {
		got[a.AssetID] = a.Tier
	}
	if got["dst"] != ImpactStrongTrustDependency {
		t.Fatalf("stronger alternative path was masked: %+v", rep.Affected)
	}
}

func TestImportedMitigatedFlagIsNotVerifiedProtection(t *testing.T) {
	env := Environment{
		Assets: []Asset{
			{ID: "src", Class: AssetLinuxServer, Enrollment: EnrollmentImported},
			{ID: "dst", Class: AssetNAS, Enrollment: EnrollmentImported},
		},
		Relationships: []TrustRelationship{
			{ID: "r1", FromAssetID: "src", ToAssetID: "dst", Type: "managed_by", Mitigated: true, MitigationNote: "manual"},
		},
	}
	rep, err := AnalyzeCompromiseImpact(env, "src", ImpactOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Affected) != 1 || rep.Affected[0].Tier == ImpactProtectedByControls {
		t.Fatalf("manual mitigated flag established protection: %+v", rep.Affected)
	}
}

func TestImpactIsDeterministicAcrossImportOrder(t *testing.T) {
	assets := []Asset{
		{ID: "a", Class: AssetLinuxServer, Enrollment: EnrollmentImported},
		{ID: "b", Class: AssetLinuxServer, Enrollment: EnrollmentImported},
		{ID: "c", Class: AssetNAS, Enrollment: EnrollmentImported},
	}
	rels := []TrustRelationship{
		{ID: "1", FromAssetID: "a", ToAssetID: "b", Type: "depends_on"},
		{ID: "2", FromAssetID: "b", ToAssetID: "c", Type: "backup_target"},
		{ID: "3", FromAssetID: "a", ToAssetID: "c", Type: "managed_by"},
	}
	first, err := AnalyzeCompromiseImpact(Environment{Assets: assets, Relationships: rels}, "a", ImpactOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reversed := []TrustRelationship{rels[2], rels[1], rels[0]}
	second, err := AnalyzeCompromiseImpact(Environment{Assets: []Asset{assets[2], assets[0], assets[1]}, Relationships: reversed}, "a", ImpactOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Affected) != len(second.Affected) {
		t.Fatalf("order changed result size: %+v vs %+v", first.Affected, second.Affected)
	}
	for i := range first.Affected {
		if first.Affected[i].AssetID != second.Affected[i].AssetID || first.Affected[i].Tier != second.Affected[i].Tier {
			t.Fatalf("non-deterministic impact: %+v vs %+v", first.Affected, second.Affected)
		}
	}
}

func TestImpactHonorsCyclesMissingAssetsRevocationAndTruncation(t *testing.T) {
	env := Environment{
		Assets: []Asset{
			{ID: "a", Class: AssetLinuxServer, Enrollment: EnrollmentImported},
			{ID: "b", Class: AssetLinuxServer, Enrollment: EnrollmentImported},
			{ID: "revoked", Class: AssetLinuxServer, Enrollment: EnrollmentRevoked},
		},
		Relationships: []TrustRelationship{
			{ID: "ab", FromAssetID: "a", ToAssetID: "b", Type: "depends_on"},
			{ID: "ba", FromAssetID: "b", ToAssetID: "a", Type: "depends_on"},
			{ID: "missing", FromAssetID: "a", ToAssetID: "ghost", Type: "depends_on"},
			{ID: "rev", FromAssetID: "a", ToAssetID: "revoked", Type: "managed_by"},
			{ID: "dup", FromAssetID: "a", ToAssetID: "b", Type: "depends_on"},
		},
	}
	rep, err := AnalyzeCompromiseImpact(env, "a", ImpactOptions{MaxAssets: 1, MaxDepth: 4})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Truncated {
		t.Fatal("expected truncation for missing asset or asset budget")
	}
	for _, aff := range rep.Affected {
		if aff.AssetID == "revoked" {
			t.Fatal("revoked asset was included")
		}
	}
}

func TestStrongAuthWithoutAuthorizationIsNotProtected(t *testing.T) {
	env := Environment{
		Assets: []Asset{
			{ID: "src", Class: AssetLinuxServer, Enrollment: EnrollmentEnrolled},
			{ID: "dst", Class: AssetLinuxServer, Enrollment: EnrollmentEnrolled},
		},
		Connections: []ConnectionRecord{{
			ID: "c1", SourceAssetID: "src", DestAssetID: "dst", Kind: ConnHostToHost, Service: "ssh",
			State: ConnObserved, TransportSecurity: EvVerifiedStrong, EndpointAuth: EvVerifiedStrong,
			Authorization: EvUnknown, Isolation: EvUnknown,
		}},
	}
	rep, err := AnalyzeCompromiseImpact(env, "src", ImpactOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Affected) != 1 || rep.Affected[0].Tier == ImpactProtectedByControls {
		t.Fatalf("auth+encryption alone classified protection: %+v", rep.Affected)
	}
}

func TestImpactStopsBeforeIndexingCanceledInput(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out, err := AnalyzeCompromiseImpactContext(ctx, Environment{Assets: []Asset{{ID: "a"}, {ID: "a"}}}, "a", ImpactOptions{})
	if err != nil || !out.Truncated || len(out.Affected) != 0 {
		t.Errorf("canceled request continued to index assets: %v", err)
	}
}

func TestUnverifiedBoundariesAvoidPerEdgeAllocation(t *testing.T) {
	now := time.Now()
	connections := make([]ConnectionRecord, 100)
	relationships := make([]TrustRelationship, 100)
	if n := testing.AllocsPerRun(5, func() {
		for i := range connections {
			if connections[i].verified(now) || relationships[i].verified(now) {
				t.Fatal("unverified edge")
			}
		}
	}); n >= 100 {
		t.Errorf("allocated %.0f objects to reject 100 pairs without any proof", n)
	}
}
