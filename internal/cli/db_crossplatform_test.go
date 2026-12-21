package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDBUpdateAndStatusCrossPlatformCLI(t *testing.T) {
	// Mock MSRC CVRF v3.0 server for --platform windows.
	msrcMux := http.NewServeMux()
	msrcMux.HandleFunc("/updates", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"ID":"2026-Dec","CurrentReleaseDate":"2026-12-08T08:00:00Z"}]}`))
	})
	msrcMux.HandleFunc("/cvrf/2026-Dec", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"DocumentTracking":{"Identification":{"ID":{"Value":"2026-Dec"}},"CurrentReleaseDate":"2026-12-08T08:00:00Z"},
			"ProductTree":{"FullProductName":[{"ProductID":"12242","Value":"Windows 11 Version 23H2 for x64-based Systems"}]},
			"Vulnerability":[{"CVE":"CVE-2026-61001","Threats":[{"Type":3,"Description":{"Value":"Critical"},"ProductID":["12242"]}],"Remediations":[{"Type":2,"Description":{"Value":"5048685"},"FixedBuild":"10.0.22631.4602","ProductID":["12242"]}]}]
		}`))
	})
	msrcSrv := httptest.NewServer(msrcMux)
	defer msrcSrv.Close()

	winDB := filepath.Join(t.TempDir(), "windows-vulndb.json")
	var out, errBuf bytes.Buffer
	cmd := New(&out, &errBuf)
	cmd.SetArgs([]string{"db", "update", "--platform", "windows", "--source", msrcSrv.URL, "--output", winDB, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db update --platform windows failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), `"advisory_count": 1`) {
		t.Fatalf("unexpected windows db update output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	cmd = New(&out, &errBuf)
	cmd.SetArgs([]string{"db", "status", "--platform", "windows", "--input", winDB, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db status --platform windows failed: %v", err)
	}
	if !strings.Contains(out.String(), `"available": true`) {
		t.Fatalf("unexpected windows db status output: %s", out.String())
	}

	// Missing windows DB reports unavailable cleanly.
	out.Reset()
	errBuf.Reset()
	cmd = New(&out, &errBuf)
	cmd.SetArgs([]string{"db", "status", "--platform", "windows", "--input", filepath.Join(t.TempDir(), "missing.json"), "--format", "terminal"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db status missing windows DB failed: %v", err)
	}

	// Mock Apple GDMF v2 PMV server for --platform macos.
	appleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"PublicAssetSets":{"macOS":[{"ProductVersion":"15.3.1","PostingDate":"2026-12-10"}]}}`))
	}))
	defer appleSrv.Close()

	macDB := filepath.Join(t.TempDir(), "apple-vulndb.json")
	out.Reset()
	errBuf.Reset()
	cmd = New(&out, &errBuf)
	cmd.SetArgs([]string{"db", "update", "--platform", "macos", "--source", appleSrv.URL, "--output", macDB, "--format", "terminal"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db update --platform macos failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "1 advisories saved") {
		t.Fatalf("unexpected macos db update output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	cmd = New(&out, &errBuf)
	cmd.SetArgs([]string{"db", "status", "--platform", "macos", "--input", macDB, "--format", "terminal"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db status --platform macos failed: %v", err)
	}

	// Invalid platform must be rejected on both update and status.
	for _, sub := range []string{"update", "status"} {
		out.Reset()
		errBuf.Reset()
		cmd = New(&out, &errBuf)
		cmd.SetArgs([]string{"db", sub, "--platform", "plan9"})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected invalid --platform error for db %s", sub)
		}
	}
}
