package netsec

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestImpactRequiresBoundProtectionAndHandlesEquivalentPaths(t *testing.T) {
	now := time.Now().UTC()
	lab := buildLabEnvironment(t, now)
	c := lab.Connections[3]
	if c.State != ConnBlockedByPolicy || !c.verified(now) {
		t.Fatal("expected signed blocked fixture")
	}
	run := func(env Environment) CompromiseImpactReport {
		t.Helper()
		r, e := AnalyzeCompromiseImpact(env, c.SourceAssetID, ImpactOptions{})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	env := Environment{GeneratedAt: now, Assets: lab.Assets, Connections: []ConnectionRecord{c}}
	if r := run(env); r.ProtectedCount != 1 {
		t.Fatal("lost a verified policy")
	}
	env.Connections[0].DestPort++
	if r := run(env); r.ProtectedCount != 0 {
		t.Error("mutated attestation retained protection")
	}
	env.Connections[0] = c
	env.GeneratedAt = now.Add(time.Hour)
	if r := run(env); r.ProtectedCount != 0 {
		t.Error("expired attestation retained protection")
	}
	env.GeneratedAt = now
	other := c
	other.ID = "other"
	other.State = ConnObserved
	other.IsAdminPlane = true
	other.proof = nil
	env.Connections = append(env.Connections, other)
	left := run(env)
	slices.Reverse(env.Connections)
	right := run(env)
	if !reflect.DeepEqual(left, right) || left.ProtectedCount != 0 {
		t.Error("duplicate label masked less protected alternate path")
	}
	env.Connections = []ConnectionRecord{c}
	env.Relationships = []TrustRelationship{{FromAssetID: c.DestAssetID, ToAssetID: "rtr-1", Type: "depends_on"}}
	if r := run(env); len(r.Affected) != 1 {
		t.Error("crossed verified deny policy")
	}
}
func TestImpactCyclesDepthUnknownAndDirection(t *testing.T) {
	env := Environment{Assets: []Asset{{ID: "a"}, {ID: "b"}, {ID: "c"}}, Relationships: []TrustRelationship{{FromAssetID: "a", ToAssetID: "b", Type: "depends_on"}, {FromAssetID: "b", ToAssetID: "a", Type: "managed_by"}, {FromAssetID: "b", ToAssetID: "c", Type: "managed_by"}}}
	run := func(depth int) CompromiseImpactReport {
		r, err := AnalyzeCompromiseImpact(env, "a", ImpactOptions{MaxDepth: depth})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(1); !r.Truncated || len(r.Affected) != 1 {
		t.Error("unreported depth truncation")
	}
	if r := run(4); len(r.Affected) != 2 || r.Affected[0].AssetID != "b" {
		t.Error("cycle included the source as affected")
	}
	env.Assets[1].Stale = true
	if r := run(4); r.UnknownCount != 2 {
		t.Error("stale intermediate claim became strong downstream")
	}
	env.Assets[0].Enrollment = EnrollmentRevoked
	if _, err := AnalyzeCompromiseImpact(env, "a", ImpactOptions{}); err == nil {
		t.Error("revoked source was accepted")
	}
	env.Assets[0].Enrollment = EnrollmentEnrolled
	env.Assets[1].Stale = false
	env.Relationships = nil
	env.Connections = []ConnectionRecord{{SourceAssetID: "b", DestAssetID: "a", Direction: "outbound", State: ConnObserved}}
	if r := run(4); len(r.Affected) != 0 {
		t.Error("reversed outbound edge")
	}
	env.Connections[0].Direction = "bidirectional"
	if r := run(4); len(r.Affected) != 1 {
		t.Error("ignored bidirectional edge")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, _ := AnalyzeCompromiseImpactContext(ctx, env, "a", ImpactOptions{}); !r.Truncated {
		t.Fatal("silent cancellation")
	}
}
