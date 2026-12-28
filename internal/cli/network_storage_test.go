package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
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
	if _, err := (networkInputs{imports: paths}).load(t.Context(), "", size-1); err == nil {
		t.Fatal("reused full per-file import allowance")
	}
	if _, err := (networkInputs{imports: paths}).load(t.Context(), "", size); err != nil {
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
	if _, err := (networkInputs{imports: paths}).load(t.Context(), "", maxNetworkBytes); err == nil {
		t.Fatal("unlimited topology files")
	}
}

func TestRedirectedNetworkTerminalIsShareable(t *testing.T) {
	p := networkFixture(t, `{"schema":"lasa.network.report/v1","source":"fixture","assets":[{"id":"10.18.62.9","class":"nas"},{"id":"finance-backup.example","class":"printer"}],"connections":[{"id":"c1","source_asset_id":"10.18.62.9","dest_asset_id":"finance-backup.example","service":"OrchidFixture029471"}]}`)
	for _, cmdName := range []string{"inventory", "connections", "impact", "topology", "posture", "devices", "counterfactual"} {
		cmd := networkCommand()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SilenceUsage = true
		args := []string{cmdName, "--import", p, "--format", "terminal"}
		if cmdName == "impact" {
			args = append(args, "--asset", "10.18.62.9")
		}
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"10.18.62.9", "finance-backup.example", "OrchidFixture029471"} {
			if bytes.Contains(buf.Bytes(), []byte(s)) {
				t.Errorf("piped %s exposed an asset or free text", cmdName)
			}
		}
	}
}

func TestNetworkDiagnosticsDoNotEchoInputs(t *testing.T) {
	p := networkFixture(t, emptyTopology)
	const secret = "fixture-private-id\x1b[31m"
	for _, args := range [][]string{{"impact", "--asset", secret}, {"inventory", "--format", secret}} {
		cmd := networkCommand()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs(append(args, "--import", p))
		cmd.SilenceUsage = true
		err := cmd.Execute()
		if err == nil {
			t.Fatal("invalid request succeeded")
		}
		buf.WriteString(err.Error())
		if bytes.Contains(buf.Bytes(), []byte("fixture-private-id")) {
			t.Errorf("%s diagnostic echoed private data", args[0])
		}
	}
}

func TestNetworkInventoryAliasesIdentifyAnalysisSources(t *testing.T) {
	execute := func(sub, file, id string) (string, error) {
		cmd := networkCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{sub, "--import", file, "--format", "html", "--asset", id})
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		err := cmd.Execute()
		return out.String(), err
	}
	input := networkFixture(t, `{"schema":"lasa.network.report/v1","source":"fixture","assets":[{"id":"sensitive-fixture","class":"router"}]}`)
	collision := networkFixture(t, `{"schema":"lasa.network.report/v1","source":"fixture","assets":[{"id":"a","class":"router"},{"id":"redacted-identity-1","class":"router"}]}`)
	for sub, heading := range map[string]string{"impact": "Hypothetical impact", "counterfactual": "Simulated changes"} {
		for _, id := range []string{"redacted-identity-1", "sensitive-fixture"} {
			out, err := execute(sub, input, id)
			if err != nil || !bytes.Contains([]byte(out), []byte(heading)) || bytes.Contains([]byte(out), []byte("sensitive-fixture")) {
				t.Errorf("%s could not use the inventory selection safely: %v", sub, err)
			}
		}
		if _, err := execute(sub, input, "missing"); err == nil {
			t.Errorf("%s accepted missing source", sub)
		}
		if _, err := execute(sub, collision, "redacted-identity-1"); err == nil {
			t.Errorf("%s accepted ambiguous source", sub)
		}
	}
}
