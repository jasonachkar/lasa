package vuln

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestLoadDBWithTrustRejectsSpoofedTrustModel(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vulndb.json")
	db := AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     time.Now().UTC(),
		TrustModel:    "signed_manifest", // attacker spoofed in JSON!
		Ecosystems:    []string{"Ubuntu:24.04"},
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadDB(dbPath)
	if err != nil {
		t.Fatalf("LoadDB failed: %v", err)
	}
	if loaded.TrustModel != "unverified_local" {
		t.Fatalf("unsigned DB without .sha256 MUST report unverified_local (never spoofed %q), got %q", db.TrustModel, loaded.TrustModel)
	}
}

func TestAlpineSecDBBlankCVEDoesNotPanic(t *testing.T) {
	raw := []byte(`{"distroversion":"v3.21","packages":[{"pkg":{"name":"openssl","secfixes":{"3.3.2-r0":["","   ","CVE-2026-1234"]}}}]}`)
	recs, err := (AlpineSecDBAdapter{}).Parse(raw)
	if err != nil {
		t.Fatalf("AlpineSecDBAdapter.Parse failed: %v", err)
	}
	if len(recs) != 1 || recs[0].ID != "CVE-2026-1234" {
		t.Fatalf("expected 1 valid CVE record after skipping blank entries, got %+v", recs)
	}
}

func TestUnfixedVendorAdvisoryMatchesInstalledPackage(t *testing.T) {
	now := time.Now().UTC()
	recs := []VendorAdvisoryRecord{
		{
			ID:            "CVE-2026-9999",
			Distro:        "debian",
			Release:       "12",
			BinaryPackage: "openssl",
			Status:        VendorAffected,
			FixedVersion:  "", // unfixed!
			Severity:      "high",
			SourceName:    "debian-security-tracker",
		},
	}
	advs := []Advisory{vendorRecordToAdvisory(recs[0])}
	if len(advs) != 1 || len(advs[0].Ranges) != 1 || advs[0].Ranges[0].Introduced != "0" {
		t.Fatalf("expected unfixed vendor record to emit open AffectedRange{Introduced:0}, got %+v", advs)
	}
	db := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     now,
		Ecosystems:    []string{"Debian:12"},
		Advisories:    advs,
	}
	pkgs := []domain.Package{{Name: "openssl", Version: "3.0.15-1~deb12u1", Manager: "dpkg"}}
	vulns, _ := Match(pkgs, "debian", "12", db, nil, now, DefaultMaxAge)
	if len(vulns) != 1 || vulns[0].ID != "CVE-2026-9999" {
		t.Fatalf("expected unfixed Debian advisory to match installed openssl, got %+v", vulns)
	}
}
