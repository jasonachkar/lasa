//go:build linux

package remediation

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
)

func TestJournalSignPreservesLargeIntegers(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	kp, err := evidence.GenerateKeyPair("int-precision", now)
	if err != nil {
		t.Fatal(err)
	}
	const bigInode = uint64(9007199254740993) // 2^53 + 1
	const bigDevice = uint64(9007199254740995)
	j := ExecutionJournal{
		Schema:                 "lasa.remediation-journal/v1",
		JournalID:              "journal-int",
		PlanDigest:             "plan",
		SnapshotEvidenceDigest: "snap",
		HostID:                 "host",
		BootID:                 "boot",
		StartedAt:              now,
		UpdatedAt:              now,
		Records: []ExecutionRecord{{
			ActionID: "A1", ExecutionID: "exec-1", AttemptID: "exec-1",
			Operation: OpChmodFile, TargetResource: "/tmp/x", ResourceType: "file",
			State: "mutation_verified", Status: "applied_verified",
			HasDevice: true, Device: bigDevice,
			HasInode: true, Inode: bigInode,
			Timestamp: now,
		}},
		LifecycleHeadSequence: 1,
		LifecycleHeadDigest:   "abc",
	}
	env, err := signJournalEnvelope(kp, j, j.HostID, now, j.LifecycleHeadSequence, j.LifecycleHeadDigest)
	if err != nil {
		t.Fatal(err)
	}
	j.EvidenceEnvelope = &env

	outer, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ExecutionJournal
	if err := StrictDecodeJSON(outer, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Records[0].Inode != bigInode || decoded.Records[0].Device != bigDevice {
		t.Fatalf("outer journal lost integer precision: inode=%d device=%d", decoded.Records[0].Inode, decoded.Records[0].Device)
	}

	var signed ExecutionJournal
	if err := StrictDecodeJSON(env.Payload, &signed); err != nil {
		t.Fatal(err)
	}
	if signed.Records[0].Inode != bigInode || signed.Records[0].Device != bigDevice {
		t.Fatalf("signed payload lost integer precision: inode=%d device=%d", signed.Records[0].Inode, signed.Records[0].Device)
	}

	// Ensure json.Unmarshal into any would have lost precision, documenting the hazard.
	var anyBody any
	if err := json.Unmarshal(env.Payload, &anyBody); err != nil {
		t.Fatal(err)
	}
	m := anyBody.(map[string]any)
	recs := m["records"].([]any)
	rec0 := recs[0].(map[string]any)
	if _, isFloat := rec0["inode"].(float64); !isFloat {
		// encoding/json into any uses float64; if this ever changes, keep the typed path anyway.
		t.Logf("inode any-type = %T", rec0["inode"])
	}
}
