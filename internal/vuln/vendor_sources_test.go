package vuln

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestVendorAdaptersAndPrecedence(t *testing.T) {
	if len(RegisteredVendorAdapters()) < 10 {
		t.Fatalf("expected >= 10 registered vendor adapters, got %d", len(RegisteredVendorAdapters()))
	}

	// 1. Debian Security Tracker: backported fix + not-affected ("0")
	debJSON := []byte(`{
	  "openssl": {
	    "CVE-2026-0001": {
	      "description": "Debian backport fix",
	      "releases": {
	        "bookworm": {"status": "resolved", "fixed_version": "3.0.11-1~deb12u2", "urgency": "high"}
	      }
	    },
	    "CVE-2026-0002": {
	      "description": "Not affected in bookworm",
	      "releases": {
	        "bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "low"}
	      }
	    }
	  }
	}`)
	debRecs, err := (DebianTrackerAdapter{}).Parse(debJSON)
	if err != nil {
		t.Fatalf("DebianTrackerAdapter.Parse: %v", err)
	}
	if len(debRecs) != 2 {
		t.Fatalf("expected 2 debian records, got %d", len(debRecs))
	}

	// Generic OSV says CVE-2026-0002 affects openssl up to 3.1.0, and CVE-2026-0001 fixed in upstream 3.2.0.
	// Authoritative Debian tracker MUST override both: suppress CVE-2026-0002 (not_affected) and use backport fix 3.0.11-1~deb12u2!
	osvAdvs := []Advisory{
		{ID: "CVE-2026-0001", Distro: "debian", Release: "12", Package: "openssl", FixedVersion: "3.2.0", Severity: "high", AdvisorySource: "OSV"},
		{ID: "CVE-2026-0002", Distro: "debian", Release: "12", Package: "openssl", FixedVersion: "3.1.0", Severity: "medium", AdvisorySource: "OSV"},
	}
	merged := MergeVendorPrecedence(osvAdvs, debRecs)
	if len(merged) != 1 {
		t.Fatalf("expected vendor not_affected to suppress CVE-2026-0002 leaving 1 advisory, got %+v", merged)
	}
	if merged[0].FixedVersion != "3.0.11-1~deb12u2" || merged[0].AdvisorySource != "debian-security-tracker" {
		t.Fatalf("expected Debian backport fix to override upstream, got %+v", merged[0])
	}

	// 2. Ubuntu Security Tracker
	ubJSON := []byte(`{"id":"USN-7000-1","title":"OpenSSL update","priority":"high","releases":{"noble":{"binaries":{"libssl3t64":{"version":"3.0.13-0ubuntu3.4"}}}}}`)
	ubRecs, err := (UbuntuTrackerAdapter{}).Parse(ubJSON)
	if err != nil || len(ubRecs) != 1 || ubRecs[0].Release != "24.04" {
		t.Fatalf("UbuntuTrackerAdapter failed: %v %+v", err, ubRecs)
	}

	// 3. CSAF 2.0 / VEX (Red Hat / Rocky / Alma / SUSE)
	csafJSON := []byte(`{
	  "document": {
	    "title": "RHSA-2026:1234",
	    "tracking": {"id": "RHSA-2026:1234", "status": "final"},
	    "aggregate_severity": {"text": "Important"}
	  },
	  "vulnerabilities": [{
	    "cve": "CVE-2026-5555",
	    "product_status": {
	      "fixed": ["AppStream-9.4:openssl-0:3.0.7-27.el9.x86_64"],
	      "known_not_affected": ["BaseOS-8.9:curl-0:7.61.1-34.el8.x86_64"]
	    }
	  }]
	}`)
	csafRecs, err := (CSAFVEXAdapter{DistroID: "rhel"}).Parse(csafJSON)
	if err != nil || len(csafRecs) != 2 {
		t.Fatalf("CSAFVEXAdapter failed: %v %+v", err, csafRecs)
	}

	// 4. Alpine SecDB
	alpJSON := []byte(`{"distroversion":"v3.20","packages":[{"pkg":{"name":"musl","secfixes":{"1.2.5-r2":["CVE-2026-9999"]}}}]}`)
	alpRecs, err := (AlpineSecDBAdapter{}).Parse(alpJSON)
	if err != nil || len(alpRecs) != 1 || alpRecs[0].Release != "3.20" || alpRecs[0].FixedVersion != "1.2.5-r2" {
		t.Fatalf("AlpineSecDBAdapter failed: %v %+v", err, alpRecs)
	}

	// 5. Arch Security Tracker
	archJSON := []byte(`[{"name":"AVG-9001","packages":["zlib"],"status":"Fixed","severity":"High","affected":"1.3.0-1","fixed":"1.3.1-1","issues":["CVE-2026-8888","CVE-2026-8889","  "]}]`)
	archRecs, err := (ArchTrackerAdapter{}).Parse(archJSON)
	if err != nil || len(archRecs) != 2 || archRecs[0].ID != "CVE-2026-8888" || archRecs[1].ID != "CVE-2026-8889" {
		t.Fatalf("ArchTrackerAdapter multi-issue failed: %v %+v", err, archRecs)
	}
}

func TestSignedAdvisoryManifestVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"schema_version":"lasa.vulndb/v1","advisories":[]}`)
	sum := sha256.Sum256(payload)
	m := SignedAdvisoryManifest{
		Schema:    "lasa.vulndb-manifest/v1",
		SHA256:    hex.EncodeToString(sum[:]),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
		Publisher: "lasa-test-publisher",
		KeyID:     "key-1",
	}
	sig := ed25519.Sign(priv, m.CanonicalPayload())
	m.SignatureB64 = base64.StdEncoding.EncodeToString(sig)

	if err := VerifySignedAdvisoryManifest(payload, m, pub); err != nil {
		t.Fatalf("expected valid signed manifest to pass, got %v", err)
	}
	// Tampered DB bytes must fail
	if err := VerifySignedAdvisoryManifest(append(payload, ' '), m, pub); err == nil {
		t.Fatal("expected tampered DB bytes to fail signature/digest check")
	}
	// Tampered signature must fail
	bad := m
	sig[0] ^= 0xff
	bad.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	if err := VerifySignedAdvisoryManifest(payload, bad, pub); err == nil {
		t.Fatal("expected tampered signature to fail verification")
	}
}

func TestCSAFProductTreeMultiArchPrecedenceSecondaryEcoAndOfflineKEV(t *testing.T) {
	// 1. CSAF product_tree with PURL + relationships resolving opaque product_id
	csaf := []byte(`{
	  "document": {"title": "RHSA-2026:9999", "tracking": {"id": "RHSA-2026:9999"}, "aggregate_severity": {"text": "Critical"}},
	  "product_tree": {
	    "branches": [{
	      "category": "architecture", "name": "x86_64",
	      "branches": [{
	        "category": "product_version", "name": "openssl",
	        "product": {
	          "name": "openssl", "product_id": "PROD-OPENSSL-X64",
	          "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl@3.0.7-28.el9?arch=x86_64"}
	        }
	      }]
	    }],
	    "relationships": [{
	      "product_reference": "PROD-OPENSSL-X64",
	      "relates_to_product_reference": "AppStream-9.4",
	      "full_product_name": {"name": "openssl on EL9", "product_id": "REL-EL9-OPENSSL-X64"}
	    }]
	  },
	  "vulnerabilities": [{"cve": "CVE-2026-4444", "product_status": {"fixed": ["REL-EL9-OPENSSL-X64"]}}]
	}`)
	recs, err := (CSAFVEXAdapter{DistroID: "rhel"}).Parse(csaf)
	if err != nil || len(recs) != 1 || recs[0].BinaryPackage != "openssl" || recs[0].FixedVersion != "3.0.7-28.el9" || recs[0].Arch != "x86_64" || recs[0].Release != "9" {
		t.Fatalf("CSAF product_tree resolution failed: err=%v recs=%+v", err, recs)
	}

	// 2. Arch-scoped not_affected MUST NOT suppress generic advisory for other architectures!
	osv := []Advisory{{ID: "CVE-2026-7777", Distro: "rhel", Release: "9", Package: "curl", FixedVersion: "8.0.0", Severity: "high", AdvisorySource: "OSV"}}
	archNotAff := []VendorAdvisoryRecord{{ID: "CVE-2026-7777", Distro: "rhel", Release: "9", BinaryPackage: "curl", Arch: "s390x", Status: VendorNotAffected}}
	merged := MergeVendorPrecedence(osv, archNotAff)
	if len(merged) != 1 {
		t.Fatalf("arch-specific not_affected must NOT suppress generic advisory across all arches, got %+v", merged)
	}

	// 2b. Authoritative will_not_fix must replace matching OSV advisory without duplicating it, and empty distro must not panic.
	osvWNF := []Advisory{{ID: "CVE-2026-7778", Distro: "debian", Release: "12", Package: "curl", Severity: "medium", AdvisorySource: "OSV"}}
	vendorWNF := []VendorAdvisoryRecord{{ID: "CVE-2026-7778", Distro: "debian", Release: "12", BinaryPackage: "curl", Status: VendorWillNotFix, Severity: "medium", SourceName: "debian-security-tracker"}}
	mergedWNF := MergeVendorPrecedence(osvWNF, vendorWNF)
	if len(mergedWNF) != 1 || mergedWNF[0].AdvisorySource != "debian-security-tracker" {
		t.Fatalf("expected will_not_fix vendor record to replace OSV without duplication, got %+v", mergedWNF)
	}
	emptyDistroAdv := vendorRecordToAdvisory(VendorAdvisoryRecord{ID: "CVE-2026-7779", BinaryPackage: "curl", Status: VendorAffected, Release: "1"})
	if emptyDistroAdv.Ecosystem != "" {
		t.Fatalf("expected empty ecosystem when distro is empty, got %q", emptyDistroAdv.Ecosystem)
	}

	// 3. Secondary ecosystem (pip/npm/snap) must NOT match native OS advisories!
	db := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     time.Now().UTC(),
		Ecosystems:    []string{"Ubuntu:24.04"},
		Advisories:    []Advisory{{ID: "CVE-2026-1234", Distro: "ubuntu", Release: "24.04", Package: "requests", Ranges: []AffectedRange{{Type: "ECOSYSTEM", Introduced: "0", Fixed: "9.0.0"}}, Severity: "high"}},
	}
	matched, _ := Match([]domain.Package{{Name: "requests", Version: "2.31.0", Manager: "pip"}}, "ubuntu", "24.04", db, nil, time.Now().UTC(), DefaultMaxAge)
	if len(matched) != 0 {
		t.Fatalf("pip package must NEVER match native Ubuntu OS advisory, got %+v", matched)
	}

	// 3b. CSAF PURL percent-decoding and case-insensitive arch query parameter.
	csafEscaped := []byte(`{
	  "document": {"title": "RHSA-2026:1111", "tracking": {"id": "RHSA-2026:1111"}, "aggregate_severity": {"text": "High"}},
	  "product_tree": {
	    "full_product_names": [{
	      "name": "gcc-c++",
	      "product_id": "PROD-GCCPP",
	      "product_identification_helper": {"purl": "pkg:rpm/redhat/gcc-c%2B%2B@11.4.1-3.el9?ARCH=x86_64"}
	    }]
	  },
	  "vulnerabilities": [{"cve": "CVE-2026-4445", "product_status": {"fixed": ["PROD-GCCPP"]}}]
	}`)
	escRecs, err := (CSAFVEXAdapter{DistroID: "rhel"}).Parse(csafEscaped)
	if err != nil || len(escRecs) != 1 || escRecs[0].BinaryPackage != "gcc-c++" || escRecs[0].Arch != "x86_64" {
		t.Fatalf("CSAF percent-encoded PURL failed: err=%v recs=%+v", err, escRecs)
	}

	// 4. Offline KEV/EPSS sidecars load cleanly without network calls; seccomp does NOT reduce priority; unpatched deleted bin != fix_installed_runtime_stale!
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vulndb.json")
	if err := os.WriteFile(filepath.Join(dir, "kev.json"), []byte(`{"cves":["CVE-2026-5555"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "epss.json"), []byte(`{"scores":{"CVE-2026-5555":0.92}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	intel := LoadThreatIntelCatalog(dbPath)
	if intel == nil || !intel.KEV["CVE-2026-5555"] || intel.EPSS["CVE-2026-5555"] < 0.9 {
		t.Fatalf("expected offline KEV/EPSS loaded, got %+v", intel)
	}
	snap := &domain.Snapshot{
		Processes: []domain.Process{{ID: "p1", PID: 10, Name: "nginx", Executable: "/usr/sbin/nginx (deleted)", Seccomp: 2}},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-5555", Package: "nginx", InstalledVersion: "1.20.0", FixedVersion: "1.24.0", Ecosystem: "Ubuntu:24.04", Severity: "high"},
		},
	}
	EnrichSnapshot(snap, intel)
	v := snap.Vulnerabilities[0]
	if v.RuntimeState == RuntimeFixInstalledStale {
		t.Fatalf("unpatched installed version 1.20.0 < 1.24.0 must NOT claim fix_installed_runtime_stale!")
	}
	if !v.KnownExploited || v.EPSSScore < 0.9 || v.ContextPriority < 90 {
		t.Fatalf("expected KEV+EPSS enriched priority without seccomp discount, got %+v", v)
	}
}

func FuzzVendorAdvisoryAdapters(f *testing.F) {
	f.Add([]byte(`{"openssl":{"CVE-2026-1":{"releases":{"bookworm":{"status":"resolved","fixed_version":"1.0"}}}}}`))
	f.Add([]byte(`{"document":{"tracking":{"id":"RHSA-1"}},"vulnerabilities":[{"cve":"CVE-2026-1"}]}`))
	f.Add([]byte(`{"distroversion":"v3.20","packages":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = (DebianTrackerAdapter{}).Parse(data)
		_, _ = (UbuntuTrackerAdapter{}).Parse(data)
		_, _ = (CSAFVEXAdapter{DistroID: "rhel"}).Parse(data)
		_, _ = (AlpineSecDBAdapter{}).Parse(data)
		_, _ = (ArchTrackerAdapter{}).Parse(data)
	})
}
