//go:build linux

package credentials

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestZeroSecretLeakageAndUnsafePermDetection(t *testing.T) {
	tmp := t.TempDir()
	// Generate an ephemeral throwaway key at test runtime so no static PEM
	// headers exist in source, and plant synthetic secret values inside
	// permissive credential files to verify LASA detects unsafe permissions
	// while NEVER leaking any secret bytes.
	const syntheticSecret = "SYNTHETIC_DO_NOT_EXPORT_TOKEN_987654321"
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	syntheticKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	keyBodyLines := strings.Split(strings.TrimSpace(syntheticKey), "\n")
	keyMarker := keyBodyLines[1]

	mustWrite := func(rel, content string, perm os.FileMode) {
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(full, perm)
	}

	mustWrite("etc/ssl/private/server.key", syntheticKey, 0o644)
	mustWrite("home/alice/.aws/credentials", "[default]\naws_secret_access_key="+syntheticSecret+"\n", 0o644)
	mustWrite("home/alice/.ssh/id_ed25519", syntheticKey, 0o600) // safe perm!
	mustWrite("var/crash/app.core", syntheticSecret, 0o644)

	c := Collector{
		Root:     linux.FS{Root: tmp, Limit: 1 << 20},
		RootPath: tmp,
		HostID:   "h-cred",
	}
	batch := c.Collect(context.Background())

	rawJSON, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), syntheticSecret) || strings.Contains(string(rawJSON), keyMarker) {
		t.Fatalf("CRITICAL PRIVACY VIOLATION: secret content leaked into collector output!")
	}

	got := map[string]string{}
	for _, o := range batch.Observations {
		got[o.Key] = o.Value
	}
	if got["cred.unsafe_tls_private_keys"] != "1" {
		t.Errorf("expected 1 unsafe TLS key, got %q", got["cred.unsafe_tls_private_keys"])
	}
	if got["cred.unsafe_secret_file_perms"] != "1" {
		t.Errorf("expected 1 unsafe user secret file (id_ed25519 0600 must be safe), got %q", got["cred.unsafe_secret_file_perms"])
	}
	if got["cred.world_readable_coredumps"] != "1" {
		t.Errorf("expected 1 world-readable coredump, got %q", got["cred.world_readable_coredumps"])
	}
}

type deniedCredReader struct{}

func (deniedCredReader) Read(string) ([]byte, error)     { return nil, os.ErrPermission }
func (deniedCredReader) Readlink(string) (string, error) { return "", os.ErrPermission }
func (deniedCredReader) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrPermission
}

func TestPermissionDeniedDirsStayUnknown(t *testing.T) {
	c := Collector{
		Root:   deniedCredReader{},
		Stat:   func(string) (os.FileInfo, error) { return nil, os.ErrPermission },
		HostID: "h-denied",
	}
	b := c.Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	for _, k := range []string{"cred.unsafe_tls_private_keys", "cred.unsafe_secret_file_perms", "cred.world_readable_coredumps"} {
		if o := byKey[k]; o.State != domain.Unknown || o.ErrorCode != "PERMISSION_DENIED" {
			t.Errorf("%s = (%s, code=%q), want (unknown, PERMISSION_DENIED)", k, o.State, o.ErrorCode)
		}
	}
}
