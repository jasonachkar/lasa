package netsec

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
)

func TestDiscoveryDoesNotAuthorizeOrVerifyNeighbors(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	env := EnvironmentFromDiscovery(discovery.Snapshot{
		CollectedAt: now,
		Neighbors: []discovery.Neighbor{{
			Address: "192.168.10.1", MAC: "00:1a:a1:00:00:01", Interface: "eth0", Family: "ipv4",
		}},
		Routes: []discovery.Route{{Destination: "0.0.0.0", Gateway: "192.168.10.1", Interface: "eth0"}},
	}, now)
	if len(env.Assets) != 2 {
		t.Fatalf("expected local observer plus one neighbor, got %d", len(env.Assets))
	}
	var a Asset
	for _, item := range env.Assets {
		if item.EvidenceSource == "passive_neighbor" {
			a = item
		}
	}
	if a.ID == "" {
		t.Fatal("missing discovered neighbor")
	}
	if a.Enrollment != EnrollmentUnverified || a.AssessmentCapable {
		t.Fatalf("discovery must not enroll or claim assessment capability: %+v", a)
	}
	if a.ClassificationState == ClassVerified {
		t.Fatal("gateway plus MAC must not verify a router identity")
	}
}

func TestMergeDiscoveryKeepsAssetsMissingFromLaterNeighborTable(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	first := EnvironmentFromDiscovery(discovery.Snapshot{
		CollectedAt: now,
		Neighbors: []discovery.Neighbor{
			{Address: "192.168.10.20", MAC: "aa:bb:cc:dd:ee:20", Interface: "eth0"},
			{Address: "192.168.10.21", MAC: "aa:bb:cc:dd:ee:21", Interface: "eth0"},
		},
	}, now)
	later := EnvironmentFromDiscovery(discovery.Snapshot{
		CollectedAt: now.Add(time.Minute),
		Neighbors: []discovery.Neighbor{
			{Address: "192.168.10.20", MAC: "aa:bb:cc:dd:ee:20", Interface: "eth0"},
		},
	}, now.Add(time.Minute))
	merged := MergeDiscovery(first, later, now.Add(time.Minute))
	neighborCount := 0
	for _, a := range merged.Assets {
		if a.EvidenceSource == "passive_neighbor" {
			neighborCount++
		}
	}
	if neighborCount != 2 {
		t.Fatalf("missing neighbor was treated as departed: %+v", merged.Assets)
	}
}
