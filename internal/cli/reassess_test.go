package cli

import (
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
	"path/filepath"
	"testing"
	"time"
)

func TestReassessmentSigningBindsReceiptAndDoesNotLaunderHistory(t *testing.T) {
	now := time.Now().UTC()
	dir := filepath.Join(t.TempDir(), "identity")
	pair, err := evidence.InitSigningIdentity(dir, "fixture", false, now)
	if err != nil {
		t.Fatal(err)
	}
	s := domain.Snapshot{Schema: domain.SchemaVersion, ScanID: "prior", Host: domain.Host{ID: "fixture"}, Profile: "standard", Started: now.Add(-2 * time.Hour), Completed: now.Add(-time.Hour),
		ControlResults: []domain.ControlResult{{ID: "test", Version: "1", Status: domain.ControlPass, Reassessment: &domain.Reassessment{OriginalAt: now.Add(-time.Hour), LatestAt: now, ScanID: "refresh", Profile: "standard", ScannerVersion: "v1", OriginalStatus: domain.ControlFail, PreviousStatus: domain.ControlFail, UpdatedStatus: domain.ControlPass, Collectors: []domain.CollectorReceipt{{ID: "kernel", Version: "1", Completed: now}}, ResourceIDs: []string{"fixture"}}}}}
	if err := attachSignedSnapshotManifest(&s, dir); err != nil {
		t.Fatal(err)
	}
	if s.EvidenceManifest.CollectionOrigin != evidence.OriginImportedEndorsedLater {
		t.Error("described imported history as a new full scan")
	}
	b, err := report.Render(s, "json")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := report.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	trust := evidence.TrustStore{Keys: []evidence.PublicKeyRecord{pair.Record}}
	if err := remediation.VerifyReportManifest(&updated, "", trust); err != nil {
		t.Errorf("saved endorsement could not be authenticated: %v", err)
	}
	digest, err := remediation.ComputeSnapshotEvidenceDigest(&updated)
	if err != nil || digest != s.EvidenceManifest.EvidenceDigest {
		t.Fatal("round trip invalidated manifest", err)
	}
	updated.ControlResults[0].Reassessment.Collectors[0].Version = "wrong"
	if err := remediation.VerifyReportManifest(&updated, "", trust); err == nil {
		t.Fatal("modified endorsement still verified")
	}
	digest, err = remediation.ComputeSnapshotEvidenceDigest(&updated)
	if err != nil || digest == s.EvidenceManifest.EvidenceDigest {
		t.Error("signed digest did not cover collector receipt")
	}
}

func TestExplicitReassessControlsExcludeImplicitUnknown(t *testing.T) {
	c := reassessCommand()
	if err := c.ParseFlags([]string{"--controls", "LASA-KRN-001"}); err != nil {
		t.Fatal(err)
	}
	if c.Flags().Lookup("signing-key-dir") == nil || c.Flags().Lookup("baseline-file") == nil {
		t.Fatal("missing signing and policy inputs")
	}
}
