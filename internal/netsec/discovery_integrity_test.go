package netsec

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestPassiveObservationScopeAndIntegrity(t *testing.T) {
	now := time.Now().UTC()
	seen := now.Add(-4 * 24 * time.Hour)
	snap := discovery.Snapshot{
		CollectedAt: seen, Truncated: true,
		Neighbors: []discovery.Neighbor{
			{Address: "192.0.2.1", MAC: "02:00:00:00:00:01", Interface: "eth0"},
			{Address: "192.0.2.1", MAC: "02:00:00:00:00:02", Interface: "eth1"},
			{Address: "fe80::5", MAC: "02:00:00:00:00:01", Interface: "eth2"},
			{Address: "not-an-address", MAC: "00:00:00:00:00:33"},
			{Address: "192.0.2.9", State: "FAILED"},
		},
		Routes:  []discovery.Route{{Gateway: "192.0.2.1", Interface: "eth0"}},
		Sockets: []discovery.Socket{{Remote: "192.0.2.1:443", Protocol: "tcp", State: "ESTABLISHED"}},
	}
	env := EnvironmentFromDiscovery(snap, now)
	if !env.Truncated || len(env.Assets) != 4 || len(env.Connections) != 0 {
		t.Errorf("incomplete or ambiguous input mishandled, truncated=%t assets=%d connections=%d", env.Truncated, len(env.Assets), len(env.Connections))
	}
	for _, a := range env.Assets {
		if !a.LastObserved.Equal(seen) || !a.Stale || !a.LastAssessed.IsZero() {
			t.Error("discovery reset source time or counted an assessment")
		}
		if a.ID == "local:observer" {
			continue
		}
		if len(a.Interfaces) != 1 || (a.Class == AssetRouter) != (a.Interfaces[0].Name == "eth0") {
			t.Error("correlated addresses or routes across distinct interfaces")
		}
	}
	slices.Reverse(snap.Neighbors)
	if reversed := EnvironmentFromDiscovery(snap, now); !reflect.DeepEqual(env.Assets, reversed.Assets) || !reflect.DeepEqual(env.Connections, reversed.Connections) {
		t.Error("neighbor ordering changed inventory")
	}
}

func TestObservedSocketDoesNotEstablishDirectionOrAuthorization(t *testing.T) {
	now := time.Now().UTC()
	socket := discovery.Socket{Protocol: "tcp6", Remote: "[fe80::3%en0]:9100", Local: "[fe80::2%en0]:56789", State: "ESTABLISHED"}
	env := EnvironmentFromDiscovery(discovery.Snapshot{CollectedAt: now,
		Neighbors: []discovery.Neighbor{{Interface: "en0", Address: "fe80::3", MAC: "02:00:00:00:00:01"}},
		Sockets:   []discovery.Socket{socket, socket, {Remote: "[fe80::3]:110", State: "LISTEN", Protocol: "tcp6"}}}, now)
	if len(env.Connections) != 1 {
		t.Fatalf("expected exactly one correlated IPv6 socket, got %d", len(env.Connections))
	}
	c := env.Connections[0]
	if c.Direction != "unknown" || c.DestPort != 9100 || c.State != ConnObserved || c.Authorization != EvUnknown || c.EndpointAuth != EvUnknown {
		t.Error("passive socket promoted or incomplete")
	}
}

func TestPassiveClassificationNeedsCorroboration(t *testing.T) {
	weak := ClassificationSignal{Kind: "gateway", Value: "gateway", Weight: 100}
	for _, signals := range [][]ClassificationSignal{{weak}, {weak, weak}, {{Kind: "service", Value: "ipp", Weight: 10}}} {
		if got := ClassifyAsset(signals, false); got.State != ClassLowConfidence {
			t.Error("one hint or duplicated hints treated as corroboration")
		}
	}
	if got := ClassifyAsset([]ClassificationSignal{{Kind: "enrolled_report", Value: "linux server"}, {Kind: "enrolled_report", Value: "windows server"}}, true); got.State != ClassConflicting {
		t.Error("inconsistent authenticated roles silently verified")
	}
	for _, name := range []string{"not-linux", "linux", "windows", "other", ""} {
		if got := ClassifyAsset([]ClassificationSignal{{Kind: "os_family", Value: name}}, true); got.State == ClassVerified {
			t.Error("OS label verified a role")
		}
	}
	for _, os := range []string{"linux", "unknown", "windows"} {
		if a := assetFromSnapshot(domain.Snapshot{Host: domain.Host{OS: os}}, EnrollmentImported); a.Class == AssetLinuxServer || a.Class == AssetWindowsWorkstation {
			t.Error("assigned role without evidence")
		}
	}
	if a := ClassifyAsset([]ClassificationSignal{{Kind: "mac_vendor", Value: "VMware"}}, false); a.Class == AssetHypervisor {
		t.Error("virtual network adapter misclassified as a hypervisor")
	}
}

func TestMergeDiscoveryDoesNotReviveOrAuthorizeHistory(t *testing.T) {
	now := time.Now().UTC()
	prev := EnvironmentFromDiscovery(discovery.Snapshot{CollectedAt: now.Add(-time.Minute), Neighbors: []discovery.Neighbor{{Address: "192.0.2.1", MAC: "02:00:00:00:00:01", Interface: "eth0"}}}, now)
	for i := range prev.Assets {
		if prev.Assets[i].ID != "local:observer" {
			prev.Assets[i].Enrollment = EnrollmentEnrolled
			prev.Assets[i].AssessmentCapable = true
		}
	}
	next := EnvironmentFromDiscovery(discovery.Snapshot{CollectedAt: now}, now)
	out := MergeDiscovery(prev, next, now)
	if out.InventorySummary.StaleCount != 1 {
		t.Error("retained missing neighbor absent from stale count")
	}
	if len(out.Assets) != 2 {
		t.Fatal("lost previously seen neighbor")
	}
	for _, a := range out.Assets {
		if a.ID != "local:observer" && (!a.Stale || a.Enrollment != EnrollmentUnverified || a.AssessmentCapable) {
			t.Error("history conferred authorization")
		}
	}
	again := MergeDiscovery(out, next, now)
	if !reflect.DeepEqual(out.Assets, again.Assets) {
		t.Error("repeated absence accumulates unbounded conflict text")
	}
}
