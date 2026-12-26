package fleet

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
)

func unsignedHostReport(hostID, scanID string, completed time.Time) []byte {
	snap := domain.Snapshot{
		Schema:     domain.SchemaVersion,
		ScanID:     scanID,
		Completed:  completed,
		Host:       domain.Host{ID: hostID, OS: "linux", Architecture: "amd64"},
		Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictFail},
	}
	domain.EmptyCollections(&snap)
	raw, _ := report.Marshal(snap)
	return raw
}

func writeSignedHostReport(t *testing.T, path, hostID, scanID, verdict string, completed time.Time, kp *evidence.KeyPair) {
	t.Helper()
	snap := domain.Snapshot{
		Schema:     domain.SchemaVersion,
		ScanID:     scanID,
		Completed:  completed,
		Host:       domain.Host{ID: hostID, OS: "linux", Architecture: "amd64"},
		Assessment: &domain.BaselineAssessment{Verdict: domain.Verdict(verdict)},
	}
	domain.EmptyCollections(&snap)
	digest, err := remediation.ComputeSnapshotEvidenceDigest(&snap)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := evidence.SignSnapshotManifest(kp, evidence.SnapshotEvidenceManifest{
		Schema:               evidence.SnapshotManifestSchemaV1,
		EvidenceDigest:       digest,
		EvidenceDigestSchema: remediation.SnapshotEvidenceDigestVersion,
		ScanID:               snap.ScanID,
		HostID:               snap.Host.ID,
		CollectionOrigin:     evidence.OriginLocallyCollectedSigned,
	}, completed)
	if err != nil {
		t.Fatal(err)
	}
	envRaw, err := json.Marshal(manifest.EvidenceEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	snap.EvidenceManifest = &domain.EvidenceManifest{
		Schema:               manifest.Schema,
		EvidenceDigest:       manifest.EvidenceDigest,
		EvidenceDigestSchema: manifest.EvidenceDigestSchema,
		ScanID:               manifest.ScanID,
		HostID:               manifest.HostID,
		CollectionOrigin:     manifest.CollectionOrigin,
		SignedAt:             manifest.SignedAt,
		EvidenceEnvelope:     envRaw,
	}
	raw, err := report.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
