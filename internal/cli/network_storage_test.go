package cli

import (
	"bytes"
	"github.com/jasonachkar/lasa/internal/netsec"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const emptyTopology = `{"schema":"lasa.network.report/v1","source":"fixture"}`

func networkFixture(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "topology.json")
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNetworkExportProtectsDestinationAndImports(t *testing.T) {
	p := networkFixture(t, emptyTopology)
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(t.TempDir(), "aliased")
	if err := os.Symlink(filepath.Dir(p), link); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(link, filepath.Base(p))
	if _, err := netsec.LoadTopologyImportFile(linked); err == nil {
		t.Error("followed linked topology parent")
	}
	output := networkFixture(t, "sentinel")
	dest := filepath.Join(t.TempDir(), "out")
	if err := os.Symlink(output, dest); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{dest, filepath.Join(link, "result"), filepath.Join(link, "created", "result")} {
		cmd := networkCommand()
		cmd.SetArgs([]string{"inventory", "--import", p, "--output", dst, "--format", "json"})
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		if err := cmd.Execute(); err == nil {
			t.Error("export followed link")
		}
	}
	if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, []byte("sentinel")) {
		t.Error("modified link target")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(p), "created")); !os.IsNotExist(err) {
		t.Error("created directory through a symlink")
	}
}

func TestAggregateNetworkByteBudget(t *testing.T) {
	p := networkFixture(t, emptyTopology)
	paths := []string{p, p}
	size := int64(len(emptyTopology) * 2)
	if _, err := loadEnvironmentWithin(nil, paths, size-1); err == nil {
		t.Fatal("reused full per-file import allowance")
	}
	if _, err := loadEnvironmentWithin(nil, paths, size); err != nil {
		t.Fatal("exact byte budget rejected", err)
	}
	cmd := networkCommand()
	out := filepath.Join(t.TempDir(), "nested", "reports", "out.json")
	cmd.SetArgs([]string{"inventory", "--import", p, "--output", out, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil || info.Size() == 0 || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Error("expected private nonempty output", err)
	}
}

func TestRejectTooManyNetworkInputs(t *testing.T) {
	file := networkFixture(t, emptyTopology)
	paths := make([]string, 257)
	for i := range paths {
		paths[i] = file
	}
	if _, err := loadEnvironment(nil, paths); err == nil {
		t.Fatal("unlimited topology files")
	}
}
