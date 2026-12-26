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

func TestNetworkExportsRedactCanariesByDefault(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "cli77aa"
	fixture := `{
  "schema": "lasa.network.report/v1",
  "source": "fixture",
  "scope": "lab",
  "assets": [{
    "id": "10.9.8.7",
    "hostname": "secret-db.internal",
    "class": "nas",
    "classification_state": "unknown",
    "enrollment": "imported",
    "observed_addresses": ["10.9.8.7"],
    "interfaces": [{"name": "eth0", "addresses": ["10.9.8.7"], "mac": "aa:bb:cc:dd:ee:ff"}],
    "device_evidence": {"api_key": "` + secret + `"}
  }, {
    "id": "nas-1",
    "class": "nas",
    "classification_state": "unknown",
    "enrollment": "imported"
  }],
  "segments": [{"id": "seg-1", "name": "corp-lan", "cidr": "10.9.8.0/24", "zone": "storage"}],
  "connections": [{"id": "c1", "source_asset_id": "10.9.8.7", "dest_asset_id": "nas-1", "service": "smb"}]
}`
	p := networkFixture(t, fixture)
	run := func(args ...string) []byte {
		t.Helper()
		cmd := networkCommand()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs(args)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, buf.String())
		}
		return buf.Bytes()
	}
	for _, format := range []string{"json", "html", "sarif", "secureobs"} {
		out := run("inventory", "--import", p, "--format", format)
		for _, leak := range []string{secret, "10.9.8.7", "aa:bb:cc:dd:ee:ff", "secret-db.internal", "10.9.8.0/24"} {
			if bytes.Contains(out, []byte(leak)) {
				t.Errorf("%s default export leaked %q", format, leak)
			}
		}
	}
	detailed := run("inventory", "--import", p, "--format", "json", "--include-topology")
	if bytes.Contains(detailed, []byte(secret)) {
		t.Fatal("include-topology JSON leaked credential")
	}
	if !bytes.Contains(detailed, []byte("10.9.8.7")) {
		t.Fatal("include-topology JSON omitted authorized address")
	}
	cmd := networkCommand()
	cmd.SetArgs([]string{"inventory", "--import", p, "--format", "yaml"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err == nil {
		t.Fatal("unsupported format silently accepted")
	}
}

func TestNetworkDiscoverIsPassiveAndDoesNotRequireReports(t *testing.T) {
	cmd := networkCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"discover", "--format", "json"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err != nil {
		t.Fatalf("discover: %v\n%s", err, buf.String())
	}
	out := buf.Bytes()
	if !bytes.Contains(out, []byte("local_passive")) && !bytes.Contains(out, []byte("passive")) {
		t.Fatalf("discover JSON missing passive mode: %s", out)
	}
	if !bytes.Contains(out, []byte(`"scope": "local_passive_discovery"`)) && !bytes.Contains(out, []byte(`"scope":"local_passive_discovery"`)) {
		t.Fatalf("discover JSON missing scope: %s", out)
	}
	if !bytes.Contains(out, []byte(`"segmentation_findings"`)) {
		t.Fatalf("discover JSON missing segmentation_findings: %s", out)
	}
	if bytes.Contains(out, []byte(`"enrollment":"enrolled"`)) {
		t.Fatal("passive discovery enrolled a device")
	}
	for _, leak := range []string{"fe80:", "192.168.", "169.254.", "239.255.", "neigh:01005e", "neigh:ffffffffffff", "neigh:fe80"} {
		if bytes.Contains(out, []byte(leak)) {
			t.Fatalf("default discover JSON leaked %q", leak)
		}
	}
	cmd = networkCommand()
	cmd.SetArgs([]string{"discover", "--format", "yaml"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err == nil {
		t.Fatal("unsupported discover format silently accepted")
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
