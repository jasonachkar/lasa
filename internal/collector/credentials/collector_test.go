package credentials

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestZeroSecretLeakageAndUnsafePermDetection(t *testing.T) {
	tmp := t.TempDir()
	// Plant synthetic secret values inside permissive credential files and verify
	// that LASA detects the unsafe permissions while NEVER leaking any secret bytes!
	const syntheticSecret = "SYNTHETIC_DO_NOT_EXPORT_TOKEN_987654321"
	const syntheticKey = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC_KEY_MATERIAL\n-----END PRIVATE KEY-----\n"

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
	if strings.Contains(string(rawJSON), syntheticSecret) || strings.Contains(string(rawJSON), "SYNTHETIC_KEY_MATERIAL") {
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
