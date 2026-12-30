//go:build unix

package update

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/deploy"
)

func TestLoadEmbeddedPinnedKeyring(t *testing.T) {
	// Verify LASA's real committed keyring loads cleanly and binds the CI signing subkey.
	checkTime := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	kr, err := LoadPinnedKeyring(deploy.SigningKeyringASCII(), deploy.PrimaryFingerprint(), checkTime)
	if err != nil {
		t.Fatalf("LoadPinnedKeyring(embedded): %v", err)
	}
	if kr.PrimaryFingerprint != deploy.PrimaryFingerprint() {
		t.Fatalf("primary fingerprint = %s, want %s", kr.PrimaryFingerprint, deploy.PrimaryFingerprint())
	}
	if len(kr.SigningKeys) < 2 {
		t.Fatalf("expected primary + bound CI signing subkey, got %d keys", len(kr.SigningKeys))
	}
	// Wrong pinned fingerprint must be rejected.
	if _, err := LoadPinnedKeyring(deploy.SigningKeyringASCII(), strings.Repeat("0", 40), checkTime); err == nil {
		t.Fatal("expected mismatching primary fingerprint to fail")
	}
}

type gpgTestFixture struct {
	home       string
	primaryFPR string
	subkeyFPR  string
	keyringASC string
}

func makeGPGFixture(t *testing.T, algo string) gpgTestFixture {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not available")
	}
	home, err := os.MkdirTemp("/tmp", "lgpg-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--homedir", home, "--kill", "all")
		_ = cmd.Run()
		_ = os.RemoveAll(home)
	})
	runGPG := func(stdin string, args ...string) string {
		t.Helper()
		full := append([]string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)
		cmd := exec.Command("gpg", full...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var out, errb bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errb
		if err := cmd.Run(); err != nil {
			t.Fatalf("gpg %v failed: %v\nstderr: %s", args, err, errb.String())
		}
		return out.String()
	}

	runGPG("", "--quick-generate-key", "LASA Updater Test <test@example.invalid>", algo, "sign", "1y")
	list := runGPG("", "--with-colons", "--fixed-list-mode", "--list-keys")
	var primaryFPR string
	seenPub := false
	for _, line := range strings.Split(list, "\n") {
		f := strings.Split(line, ":")
		if len(f) > 9 && f[0] == "pub" {
			seenPub = true
		} else if seenPub && len(f) > 9 && f[0] == "fpr" {
			primaryFPR = f[9]
			break
		}
	}
	if len(primaryFPR) != 40 {
		t.Fatalf("could not extract primary fingerprint from:\n%s", list)
	}

	runGPG("", "--quick-add-key", primaryFPR, algo, "sign", "1y")
	list = runGPG("", "--with-colons", "--fixed-list-mode", "--list-keys", primaryFPR)
	var subFPR string
	seenSub := false
	for _, line := range strings.Split(list, "\n") {
		f := strings.Split(line, ":")
		if len(f) > 9 && f[0] == "sub" {
			seenSub = true
		} else if seenSub && len(f) > 9 && f[0] == "fpr" {
			subFPR = f[9]
			break
		}
	}
	if len(subFPR) != 40 {
		t.Fatalf("could not extract subkey fingerprint from:\n%s", list)
	}

	keyringASC := runGPG("", "--armor", "--export", primaryFPR)
	return gpgTestFixture{
		home:       home,
		primaryFPR: primaryFPR,
		subkeyFPR:  subFPR,
		keyringASC: keyringASC,
	}
}

func (f gpgTestFixture) signDetached(t *testing.T, keyFPR string, data []byte) string {
	t.Helper()
	inPath := filepath.Join(f.home, "payload.bin")
	sigPath := filepath.Join(f.home, "payload.bin.asc")
	if err := os.WriteFile(inPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("gpg", "--homedir", f.home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "",
		"--local-user", keyFPR+"!", "--digest-algo", "SHA256", "--armor", "--detach-sign", "--output", sigPath, inPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gpg detach-sign failed: %v\n%s", err, string(out))
	}
	raw, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestOpenPGPVerifyRealGPGSignatures(t *testing.T) {
	for _, algo := range []string{"rsa3072", "ed25519"} {
		t.Run(algo, func(t *testing.T) {
			fx := makeGPGFixture(t, algo)
			now := time.Now().UTC()
			kr, err := LoadPinnedKeyring(fx.keyringASC, fx.primaryFPR, now)
			if err != nil {
				t.Fatalf("LoadPinnedKeyring(%s): %v", algo, err)
			}

			payload := []byte(`{"schema":"lasa.release/v1","version":"0.3.0"}` + "\n")
			sig := fx.signDetached(t, fx.subkeyFPR, payload)

			verified, err := kr.VerifyDetached(payload, sig, now)
			if err != nil {
				t.Fatalf("VerifyDetached(subkey, %s): %v", algo, err)
			}
			if verified.SignerFingerprint != fx.subkeyFPR {
				t.Fatalf("signer = %s, want subkey %s", verified.SignerFingerprint, fx.subkeyFPR)
			}

			// Primary key signature must also verify.
			sigPrimary := fx.signDetached(t, fx.primaryFPR, payload)
			verifiedP, err := kr.VerifyDetached(payload, sigPrimary, now)
			if err != nil {
				t.Fatalf("VerifyDetached(primary, %s): %v", algo, err)
			}
			if verifiedP.SignerFingerprint != fx.primaryFPR {
				t.Fatalf("signer = %s, want primary %s", verifiedP.SignerFingerprint, fx.primaryFPR)
			}

			// Tampered payload must be rejected.
			tampered := append([]byte(nil), payload...)
			tampered[0] = ' '
			if _, err := kr.VerifyDetached(tampered, sig, now); err == nil {
				t.Fatal("expected tampered payload to fail signature verification")
			}

			// Expired key check (2 years in the future exceeds 1y expiry).
			if _, err := kr.VerifyDetached(payload, sig, now.Add(2*365*24*time.Hour)); err == nil {
				t.Fatal("expected expired key verification to fail")
			}

			// Foreign key signature must be rejected.
			other := makeGPGFixture(t, algo)
			foreignSig := other.signDetached(t, other.subkeyFPR, payload)
			if _, err := kr.VerifyDetached(payload, foreignSig, now); err == nil {
				t.Fatal("expected foreign key signature to fail")
			}
		})
	}
}

func TestManifestValidation(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	exp := now.Add(24 * time.Hour)
	valid := ReleaseManifest{
		Schema:          ManifestSchema,
		Version:         "0.3.0",
		Channel:         "stable",
		PublishedAt:     now.Add(-time.Hour),
		ExpiresAt:       &exp,
		SourceRevision:  strings.Repeat("a", 40),
		ReleaseNotesURL: "https://github.com/jasonachkar/lasa/releases/tag/v0.3.0",
		Artifacts: []ManifestArtifact{
			{
				OS:     "linux",
				Arch:   "amd64",
				Format: "tar.gz",
				URL:    "https://github.com/jasonachkar/lasa/releases/download/v0.3.0/lasa-0.3.0-linux-amd64.tar.gz",
				Size:   2500000,
				SHA256: strings.Repeat("b", 64),
			},
		},
	}

	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseManifest(raw, now, DefaultAllowedHosts); err != nil {
		t.Fatalf("valid manifest failed: %v", err)
	}

	// Expired manifest rejected.
	past := now.Add(-time.Minute)
	expired := valid
	expired.ExpiresAt = &past
	rawExp, _ := json.Marshal(expired)
	if _, err := ParseManifest(rawExp, now, DefaultAllowedHosts); err == nil {
		t.Fatal("expired manifest was accepted")
	}

	// Untrusted host rejected.
	evil := valid
	evil.Artifacts = []ManifestArtifact{valid.Artifacts[0]}
	evil.Artifacts[0].URL = "https://evil.example/lasa.tar.gz"
	rawEvil, _ := json.Marshal(evil)
	if _, err := ParseManifest(rawEvil, now, DefaultAllowedHosts); err == nil {
		t.Fatal("untrusted artifact host was accepted")
	}

	// HTTP (non-TLS) rejected.
	httpMan := valid
	httpMan.ReleaseNotesURL = "http://github.com/jasonachkar/lasa/releases/tag/v0.3.0"
	rawHTTP, _ := json.Marshal(httpMan)
	if _, err := ParseManifest(rawHTTP, now, DefaultAllowedHosts); err == nil {
		t.Fatal("HTTP URL was accepted")
	}

	// Prerelease channel rejected.
	pre := valid
	pre.Channel = "beta"
	rawPre, _ := json.Marshal(pre)
	if _, err := ParseManifest(rawPre, now, DefaultAllowedHosts); err == nil {
		t.Fatal("non-stable channel was accepted")
	}

	// Unknown JSON field rejected.
	if _, err := ParseManifest([]byte(`{"schema":"lasa.release/v1","unknown_field":1}`), now, DefaultAllowedHosts); err == nil {
		t.Fatal("unknown JSON field was accepted")
	}

	// Duplicate (os, arch, format) artifact rejected.
	dup := valid
	dup.Artifacts = []ManifestArtifact{valid.Artifacts[0], valid.Artifacts[0]}
	rawDup, _ := json.Marshal(dup)
	if _, err := ParseManifest(rawDup, now, DefaultAllowedHosts); err == nil {
		t.Fatal("duplicate (os, arch, format) artifact was accepted")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestHTTPFetcherSecurity(t *testing.T) {
	// Reject non-HTTPS before even hitting the transport.
	f := NewHTTPFetcher("0.2.2", []string{"lasa.secureobs.com", "objects.githubusercontent.com"})
	if _, err := f.Fetch(context.Background(), "http://lasa.secureobs.com/test", 1024); err == nil {
		t.Fatal("expected HTTP URL to be rejected")
	}

	// Test redirect policy, size cap, and HTTP error handling without opening sockets.
	f.Client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mk := func(code int, body string, loc string) *http.Response {
			h := make(http.Header)
			if loc != "" {
				h.Set("Location", loc)
			}
			return &http.Response{
				StatusCode:    code,
				Header:        h,
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       r,
			}
		}
		switch r.URL.Path {
		case "/ok":
			return mk(http.StatusOK, "hello", ""), nil
		case "/big":
			return mk(http.StatusOK, strings.Repeat("A", 2048), ""), nil
		case "/redir-evil":
			return mk(http.StatusFound, "", "https://evil.example/payload"), nil
		case "/redir-http":
			return mk(http.StatusFound, "", "http://lasa.secureobs.com/ok"), nil
		case "/redir-ok":
			return mk(http.StatusFound, "", "https://objects.githubusercontent.com/ok"), nil
		default:
			return mk(http.StatusNotFound, "not found", ""), nil
		}
	})

	got, err := f.Fetch(context.Background(), "https://lasa.secureobs.com/redir-ok", 1024)
	if err != nil || string(got) != "hello" {
		t.Fatalf("trusted redirect failed: %q, %v", string(got), err)
	}
	if _, err := f.Fetch(context.Background(), "https://lasa.secureobs.com/redir-evil", 1024); err == nil {
		t.Fatal("redirect to untrusted host was allowed")
	}
	if _, err := f.Fetch(context.Background(), "https://lasa.secureobs.com/redir-http", 1024); err == nil {
		t.Fatal("HTTP downgrade redirect was allowed")
	}
	if _, err := f.Fetch(context.Background(), "https://lasa.secureobs.com/big", 512); err == nil {
		t.Fatal("oversized body was allowed")
	}
	if _, err := f.Fetch(context.Background(), "https://lasa.secureobs.com/missing", 512); err == nil {
		t.Fatal("404 response was allowed")
	}
}

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.release/v1","version":"0.3.0","channel":"stable"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseManifest(data, now, DefaultAllowedHosts)
	})
}

func FuzzOpenPGPVerify(f *testing.F) {
	f.Add([]byte("hello"), "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n")
	checkTime := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	kr, err := LoadPinnedKeyring(deploy.SigningKeyringASCII(), deploy.PrimaryFingerprint(), checkTime)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte, sig string) {
		_, _ = kr.VerifyDetached(data, sig, checkTime)
	})
}

func TestValidateTrustedURLRejectsNonDefaultPorts(t *testing.T) {
	if err := validateTrustedURL("https://lasa.secureobs.com:443/releases/stable.json", DefaultAllowedHosts); err != nil {
		t.Errorf("explicit :443 should be allowed, got %v", err)
	}
	for _, raw := range []string{
		"https://lasa.secureobs.com:8443/releases/stable.json",
		"https://github.com:9999/jasonachkar/lasa",
	} {
		if err := validateTrustedURL(raw, DefaultAllowedHosts); err == nil {
			t.Errorf("validateTrustedURL(%q) = nil, want error for non-443 port", raw)
		}
	}
}
