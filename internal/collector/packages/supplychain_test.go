//go:build linux

package packages

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestSecondaryEcosystemInventoryAndUnsafeLDSoConf(t *testing.T) {
	tmp := t.TempDir()
	write := func(rel, content string) {
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/lib/python3/dist-packages/requests-2.32.3.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n\nBody")
	write("usr/lib/node_modules/eslint/package.json", `{"name":"eslint","version":"9.0.0"}`)
	write("var/lib/snapd/snaps/core24_1.snap", "")
	write("etc/ld.so.conf.d/custom.conf", "/tmp/evil-libs\n")

	c := Collector{
		Root:     linux.FS{Root: tmp, Limit: 1 << 20},
		PkgRoot:  linux.FS{Root: tmp, Limit: 1 << 20},
		RootPath: tmp,
		HostID:   "h-pkg",
	}
	batch := c.Collect(context.Background())

	foundPy, foundNode, foundSnap := false, false, false
	for _, p := range batch.Packages {
		if p.Manager == "pip" && p.Name == "requests" && p.Version == "2.32.3" {
			foundPy = true
		}
		if p.Manager == "npm" && p.Name == "eslint" && p.Version == "9.0.0" {
			foundNode = true
		}
		if p.Manager == "snap" && p.Name == "core24" && p.Version == "rev1" {
			foundSnap = true
		}
	}
	if !foundPy || !foundNode || !foundSnap {
		t.Fatalf("expected pip/npm/snap packages discovered without exec, got %+v", batch.Packages)
	}
	got := map[string]string{}
	for _, o := range batch.Observations {
		got[o.Key] = o.Value
	}
	if got["pkg.ldso_unsafe_paths_count"] != "1" {
		t.Fatalf("expected 1 unsafe ld.so.conf path, got %q", got["pkg.ldso_unsafe_paths_count"])
	}
}
