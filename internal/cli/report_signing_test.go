package cli

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
)

func TestSignatureBindsFullReportAfterRoundTrip(t *testing.T) {
	now := time.Now().UTC()
	dir := filepath.Join(t.TempDir(), "keys")
	kp, err := evidence.InitSigningIdentity(dir, "fixture", false, now)
	if err != nil {
		t.Fatal(err)
	}
	trust := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp.Record}}
	s := domain.Snapshot{Schema: domain.SchemaVersion, ScanID: "scan", Host: domain.Host{ID: "asset", OS: "linux", Architecture: "amd64"}, Completed: now, Started: now.Add(-time.Second), Complete: true, Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictFail}}
	if err = attachSignedSnapshotManifest(&s, dir); err != nil {
		t.Fatal(err)
	}
	raw, err := report.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*domain.Snapshot){
		"verdict":    func(s *domain.Snapshot) { s.Assessment.Verdict = domain.VerdictPass },
		"coverage":   func(s *domain.Snapshot) { s.Assessment.Passed = 1234 },
		"complete":   func(s *domain.Snapshot) { s.Complete = false },
		"details":    func(s *domain.Snapshot) { s.Host.Architecture = "arm64" },
		"inventory":  func(s *domain.Snapshot) { s.Packages = []domain.Package{{Name: "changed"}} },
		"collectors": func(s *domain.Snapshot) { s.CollectionFingerprint = "changed" },
	} {
		restored, err := report.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = remediation.VerifyReportManifest(&restored, "", trust); err != nil {
			t.Fatal(err)
		}
		change(&restored)
		if err = remediation.VerifyReportManifest(&restored, "", trust); err == nil {
			t.Errorf("signed report accepted changed %s", name)
		}
	}
}
