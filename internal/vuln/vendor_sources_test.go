package vuln

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"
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
	archJSON := []byte(`[{"name":"AVG-9001","packages":["zlib"],"status":"Fixed","severity":"High","affected":"1.3.0-1","fixed":"1.3.1-1","issues":["CVE-2026-8888"]}]`)
	archRecs, err := (ArchTrackerAdapter{}).Parse(archJSON)
	if err != nil || len(archRecs) != 1 || archRecs[0].ID != "CVE-2026-8888" {
		t.Fatalf("ArchTrackerAdapter failed: %v %+v", err, archRecs)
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
