package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/vuln"
)

func TestDBUpdateVendorFeedCLIAndSignedManifestTrustEnforcement(t *testing.T) {
	// Serve an authoritative Debian Security Tracker JSON fixture over local HTTP.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
		  "openssl": {
		    "CVE-2026-1001": {
		      "description": "Debian backport fix",
		      "releases": {
		        "bookworm": {"status": "resolved", "fixed_version": "3.0.11-1~deb12u2", "urgency": "high"}
		      }
		    }
		  }
		}`))
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "vulndb.json")
	var out, errOut bytes.Buffer
	cmd := New(&out, &errOut)
	cmd.SetArgs([]string{
		"db", "update",
		"--skip-osv",
		"--vendor-feed", "debian-security-tracker=" + srv.URL,
		"--output", dbPath,
		"--format", "json",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("lasa db update --vendor-feed failed: %v (stderr=%s)", err, errOut.String())
	}

	// Verify offline matching consumes the vendor-sourced advisory!
	db, err := vuln.LoadDB(dbPath)
	if err != nil {
		t.Fatalf("LoadDB: %v", err)
	}
	matches, status := vuln.Match(
		[]domain.Package{{Name: "openssl", Version: "3.0.11-1~deb12u1", Arch: "amd64", Manager: "dpkg"}},
		"debian", "12", db, nil, time.Now().UTC(), vuln.DefaultMaxAge,
	)
	if !status.Available || !status.DistroCovered || len(matches) != 1 || matches[0].ID != "CVE-2026-1001" {
		t.Fatalf("expected vendor advisory match CVE-2026-1001, got status=%+v matches=%+v", status, matches)
	}

	// Signed manifest trust enforcement via lasa db status --trusted-pubkey:
	// 1. Missing manifest MUST fail (zero silent fallback to unsigned DB!)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	out.Reset()
	errOut.Reset()
	cmd = New(&out, &errOut)
	cmd.SetArgs([]string{"db", "status", "--input", dbPath, "--trusted-pubkey", pubHex, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db status execution failed: %v", err)
	}
	var stResp struct {
		Status domain.VulnDBStatus `json:"status"`
	}
	if err := json.Unmarshal(out.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.Status.Available {
		t.Fatalf("CRITICAL: --trusted-pubkey with missing manifest MUST NOT fall back to unsigned DB: %+v", stResp.Status)
	}

	// 2. Valid Ed25519 manifest MUST succeed with TrustModel == "signed_manifest"!
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawDB)
	m := vuln.SignedAdvisoryManifest{
		Schema:    "lasa.vulndb-manifest/v1",
		SHA256:    hex.EncodeToString(sum[:]),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
		Publisher: "lasa-test",
		KeyID:     "k1",
	}
	m.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.CanonicalPayload()))
	mBytes, _ := json.Marshal(m)
	if err := os.WriteFile(dbPath+".manifest.json", mBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errOut.Reset()
	cmd = New(&out, &errOut)
	cmd.SetArgs([]string{"db", "status", "--input", dbPath, "--trusted-pubkey", pubHex, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db status with signed manifest failed: %v", err)
	}
	if err := json.Unmarshal(out.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if !stResp.Status.Available || stResp.Status.TrustModel != "signed_manifest" {
		t.Fatalf("expected signed_manifest trust model, got %+v", stResp.Status)
	}
}
