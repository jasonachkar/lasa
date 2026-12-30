package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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

func TestEvidenceVerifyRejectsRevokedKeyResuppliedViaTrustedKey(t *testing.T) {
	now := time.Now().UTC()
	dir := filepath.Join(t.TempDir(), "keys")
	kp, err := evidence.InitSigningIdentity(dir, "fixture", false, now)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "pub.json")
	if err := evidence.ExportPublicKey(kp, pubPath); err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(dir, kp.Record); err != nil {
		t.Fatal(err)
	}
	if err := evidence.RevokeTrustedKey(dir, kp.Record.KeyID, now); err != nil {
		t.Fatal(err)
	}
	s := domain.Snapshot{Schema: domain.SchemaVersion, ScanID: "scan", Host: domain.Host{ID: "asset", OS: "linux", Architecture: "amd64"}, Completed: now, Started: now.Add(-time.Second), Complete: true, Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictPass}}
	if err := attachSignedSnapshotManifest(&s, dir); err != nil {
		t.Fatal(err)
	}
	raw, err := report.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	repPath := filepath.Join(t.TempDir(), "signed.json")
	if err := os.WriteFile(repPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	cmd := New(&out, &errBuf)
	cmd.SetArgs([]string{"evidence", "verify", "--input", repPath, "--trust-store-dir", dir, "--trusted-key", pubPath})
	err = cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked key rejection, got err=%v", err)
	}
}
