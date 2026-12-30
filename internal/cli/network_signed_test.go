package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
)

func TestNetworkSignedImportsRequireIndependentGrants(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trusted")
	now := time.Now().UTC().Truncate(time.Second)
	kp, err := evidence.GenerateKeyPair("fixture", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = evidence.TrustPublicKey(dir, kp.Record); err != nil {
		t.Fatal(err)
	}
	g := netsec.DeviceGrant{AssetID: "edge-fixture", Class: netsec.AssetRouter, ResourceID: "wan-port", CollectorID: "router-reader", Scope: "test-site", KeyID: kp.Record.KeyID, Keys: []string{"dev.mgmt.wan_exposed"}, ValidFrom: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour)}
	p := netsec.TopologyGrant{Scope: g.Scope, CollectorID: "policy-reader", KeyID: g.KeyID, ValidFrom: g.ValidFrom, ExpiresAt: g.ExpiresAt, AssetIDs: []string{g.AssetID, "guest-fixture"}}
	writeGrants := func(gs ...netsec.DeviceGrant) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schema": "lasa.network.grants/v1", "devices": gs, "topologies": []netsec.TopologyGrant{p}})
		if err != nil {
			t.Fatal(err)
		}
		st, err := storage.OpenExistingState(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err = st.AtomicFile("network-grants.json", raw); err != nil {
			t.Fatal(err)
		}
	}
	sign := func(typ, id string, payload any) string {
		t.Helper()
		e, err := evidence.SignPayload(kp, typ, payload, id, now, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return networkFixture(t, string(raw))
	}
	rec := domain.EvidenceRecord{ID: "obs", AssetID: g.AssetID, ResourceID: g.ResourceID, CollectorID: g.CollectorID, Key: g.Keys[0], Boolean: new(false), Source: domain.SourceSignedImport, Verification: domain.Verified, Integrity: domain.Verified, AuthorizationScope: g.Scope, CollectedAt: now, ExpiresAt: now.Add(time.Hour), Confidence: domain.ConfidenceHigh}
	bundle := netsec.DeviceEvidenceBundle{Schema: netsec.DeviceEvidenceSchema, Class: g.Class, Records: []domain.EvidenceRecord{rec}}
	filename := sign(netsec.DeviceEvidencePayload, g.AssetID, bundle)
	imp := netsec.TopologyImport{Schema: netsec.NetworkReportSchema, Source: p.CollectorID, Scope: g.Scope, CollectedAt: now, ExpiresAt: rec.ExpiresAt, Assets: []netsec.Asset{{ID: g.AssetID, Class: g.Class}, {ID: "guest-fixture", Class: netsec.AssetUnmanaged}}}
	edge := rec
	edge.ID, edge.ResourceID, edge.CollectorID, edge.Key, edge.Boolean = "rule", "c1", p.CollectorID, "boundary.connection", new(true)
	imp.Connections = []netsec.ConnectionRecord{{ID: "c1", SourceAssetID: g.AssetID, DestAssetID: "guest-fixture", Kind: netsec.ConnHostToHost, State: netsec.ConnBlockedByPolicy, Isolation: netsec.EvVerifiedStrong, ObservedAt: now, Evidence: &edge}}
	policy := sign(netsec.TopologyPayload, g.Scope, imp)
	args := []string{"--trust-dir", dir, "--signed", filename}
	run := func(wantErr bool, sub string, args ...string) report.NetworkExport {
		t.Helper()
		cmd := networkCommandWithDiscovery(func(context.Context) (discovery.Snapshot, error) {
			t.Fatal("unexpected passive collection")
			return discovery.Snapshot{}, nil
		})
		var out bytes.Buffer
		cmd.SilenceUsage = true
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{sub, "--format", "json"}, args...))
		err := cmd.Execute()
		if (err != nil) != wantErr {
			t.Fatalf("unexpected signed import status %v", err)
		}
		var r report.NetworkExport
		if err == nil {
			if err = json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
		}
		if strings.Contains(out.String(), "edge-fixture") || strings.Contains(out.String(), dir) {
			t.Fatal("asset or local trust data in output")
		}
		return r
	}
	run(true, "devices", "--signed", filename)
	run(true, "devices", args...)
	writeGrants(g)
	got := run(false, "posture", args...).Posture
	if got == nil || got.TotalAssets != 1 || got.DeviceControlsPassed != 1 || got.DeviceControlsFailed != 0 || got.DeviceControlsUnknown == 0 || got.EnrolledAssets != 0 {
		t.Fatalf("missing or overstated signed posture %+v", got)
	}
	for _, in := range [][]string{append(args, "--signed", policy), {"--signed", policy, "--signed", filename, "--trust-dir", dir}} {
		got = run(false, "posture", in...).Posture
		if got == nil || got.TotalAssets != 2 || got.DeviceControlsPassed != 1 || got.EnrolledAssets != 0 {
			t.Fatalf("incorrect join %+v", got)
		}
		edges := run(false, "connections", append(in, "--include-topology")...).Connections
		if len(edges) != 1 || edges[0].State != netsec.ConnBlockedByPolicy {
			t.Fatalf("lost signed policy %+v", edges)
		}
	}
	bundle.Records[0].Boolean = new(true)
	violation := sign(netsec.DeviceEvidencePayload, g.AssetID, bundle)
	got = run(false, "posture", "--signed", violation, "--trust-dir", dir).Posture
	if got == nil || got.DeviceControlsFailed != 1 || got.DeviceControlsPassed != 0 {
		t.Fatalf("ignored a violation %+v", got)
	}
	run(true, "devices", append(args, "--signed", violation)...)
	unsigned, _ := json.Marshal(imp)
	run(true, "posture", append(args, "--import", networkFixture(t, string(unsigned)))...)
	writeGrants(g, g)
	run(true, "posture", args...)
	revoked := g
	revoked.Revoked = true
	writeGrants(revoked)
	run(true, "devices", args...)
	writeGrants(g)
	if err = evidence.RevokeTrustedKey(dir, g.KeyID, now); err != nil {
		t.Fatal(err)
	}
	run(true, "devices", args...)
}

func TestNetworkExportBlockedInsideTrustDirSubtree(t *testing.T) {
	base := t.TempDir()
	trustDir := filepath.Join(base, "trusted")
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(trustDir, alias); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		target string
		want   bool
	}{
		{"direct child", filepath.Join(trustDir, "export.json"), true},
		{"nested subdir", filepath.Join(trustDir, "sub", "deep", "export.json"), true},
		{"trust dir itself", trustDir, true},
		{"symlink alias subdir", filepath.Join(alias, "sub", "export.json"), true},
		{"sibling dir prefix", filepath.Join(base, "trusted-exports", "export.json"), false},
	}
	for _, tc := range cases {
		if got := pathWithinDir(trustDir, tc.target); got != tc.want {
			t.Errorf("%s: pathWithinDir(%q, %q) = %v, want %v", tc.name, trustDir, tc.target, got, tc.want)
		}
	}

	in := networkInputs{signed: []string{"fixture.json"}, trustDir: trustDir}
	for _, badOut := range []string{
		filepath.Join(trustDir, "export.json"),
		filepath.Join(trustDir, "sub", "deep", "export.json"),
		trustDir,
		filepath.Join(alias, "sub", "export.json"),
	} {
		if _, err := in.policy(badOut); err == nil {
			t.Errorf("expected policy(%q) to reject output inside trust directory subtree", badOut)
		}
	}
}
