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
	for _, f := range env.SegmentationFindings {
		if f.RuleID == "LASA-XNET-VIS-0001" {
			for _, id := range f.AssetIDs {
				if id == "local:observer" {
					t.Fatal("local observer was reported as an unverified neighbor")
				}
			}
		}
	}
}

func TestDiscoverySkipsNonDeviceNeighborsAndMergesDuplicateMACs(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	env := EnvironmentFromDiscovery(discovery.Snapshot{
		CollectedAt: now,
		Neighbors: []discovery.Neighbor{
			{Address: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:01", Interface: "lo0"},
			{Address: "::1", MAC: "aa:bb:cc:dd:ee:02", Interface: "lo0"},
			{Address: "239.255.255.250", MAC: "01:00:5e:7f:ff:fa", Interface: "en0"},
			{Address: "192.168.10.20", MAC: "ff:ff:ff:ff:ff:ff", Interface: "en0"},
			{Address: "192.168.10.21", MAC: "00:00:00:00:00:00", Interface: "en0"},
			{Address: "192.168.10.30", MAC: "aa:bb:cc:dd:ee:30", Interface: "en0"},
			{Address: "fe80::30", MAC: "aa:bb:cc:dd:ee:30", Interface: "en0"},
			{Address: "192.168.10.31", MAC: "aa:bb:cc:dd:ee:31", Interface: "en0"},
		},
		Routes: []discovery.Route{{Destination: "0.0.0.0", Gateway: "192.168.10.30", Interface: "en0"}},
	}, now)
	neighbors := 0
	seen := map[string]int{}
	var gateway Asset
	for _, a := range env.Assets {
		if a.EvidenceSource != "passive_neighbor" {
			continue
		}
		neighbors++
		seen[a.ID]++
		if a.ID == "neigh:aabbccddee30" {
			gateway = a
		}
	}
	if neighbors != 2 {
		t.Fatalf("expected two device neighbors after skipping non-devices and merging MACs, got %d: %+v", neighbors, env.Assets)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("duplicate asset id %s appeared %d times", id, n)
		}
	}
	if gateway.ID == "" || gateway.Class != AssetRouter {
		t.Fatalf("merged gateway neighbor lost router inference: %+v", gateway)
	}
	if len(gateway.ObservedAddresses) != 2 {
		t.Fatalf("merged neighbor dropped an observed address: %+v", gateway.ObservedAddresses)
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
