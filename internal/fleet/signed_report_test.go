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
	writeSignedFixture(t, path, hostID, scanID, verdict, completed, kp, remediation.FullReportDigestVersion)
}
func writeSignedFixture(t *testing.T, path, hostID, scanID, verdict string, completed time.Time, kp *evidence.KeyPair, digestVersion string, options ...func(*domain.Snapshot)) {
	t.Helper()
	snap := domain.Snapshot{
		Schema:    domain.SchemaVersion,
		ScanID:    scanID,
		Completed: completed,
		Host:      domain.Host{ID: hostID, OS: "linux", Architecture: "amd64"},
		Started:   completed.Add(-time.Minute), Complete: true, Profile: "standard", CollectionFingerprint: "fixture-scope",
		ControlResults: []domain.ControlResult{{ID: "fixture-1", Version: "1", Mandatory: true, Status: domain.ControlStatus(verdict)}},
		Assessment:     &domain.BaselineAssessment{Baseline: "general", PolicyFingerprint: "fixture-policy", Verdict: domain.Verdict(verdict), TotalControls: 1, MandatoryControls: 1},
	}
	switch verdict {
	case "PASS":
		snap.Assessment.Passed = 1
	case "FAIL":
		snap.Assessment.Failed = 1
		snap.Assessment.MandatoryFailed = 1
	default:
		t.Fatalf("unexpected fixture verdict %s", verdict)
	}
	snap.Observations = []domain.Observation{{ID: "fixture-obs", Key: "fixture.key", Subject: hostID, Collector: "fixture", State: domain.Observed, Value: verdict, At: completed}}
	snap.Coverage = []domain.Coverage{{Collector: "fixture", Version: "1", Complete: true, Started: snap.Started, Completed: completed}}
	snap.ControlResults[0].Evidence = []string{"fixture-obs"}
	for _, configure := range options {
		configure(&snap)
	}
	domain.EmptyCollections(&snap)
	digest, err := remediation.ComputeReportDigest(&snap)
	if digestVersion == remediation.SnapshotEvidenceDigestVersion {
		digest, err = remediation.ComputeSnapshotEvidenceDigest(&snap)
	}
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := evidence.SignSnapshotManifest(kp, evidence.SnapshotEvidenceManifest{
		Schema:               evidence.SnapshotManifestSchemaV1,
		EvidenceDigest:       digest,
		EvidenceDigestSchema: digestVersion,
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
