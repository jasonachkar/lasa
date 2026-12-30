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

func TestLDSOPathBoundariesAndCRLFDistInfo(t *testing.T) {
	if !isUnsafeLDSOPath("/tmp") || !isUnsafeLDSOPath("/tmp/evil") || !isUnsafeLDSOPath("/opt/../tmp/x") || !isUnsafeLDSOPath("relative/lib") {
		t.Fatal("expected unsafe ld.so paths to be flagged")
	}
	if isUnsafeLDSOPath("/tmpdata/lib") || isUnsafeLDSOPath("/opt/lib..v2") || isUnsafeLDSOPath("/usr/local/lib") {
		t.Fatal("expected benign ld.so paths not to be flagged")
	}
	name, ver := parsePythonDistInfoMetadata("Metadata-Version: 2.1\r\nName: urllib3\r\nVersion: 2.2.3\r\n\r\nName: ignored\r\n")
	if name != "urllib3" || ver != "2.2.3" {
		t.Fatalf("parsePythonDistInfoMetadata CRLF = (%q, %q), want (urllib3, 2.2.3)", name, ver)
	}
}

func TestAPTAndRPMConfCommentAndLineParsing(t *testing.T) {
	unauth, auto := parseAPTConfFlags(`
// APT::Get::AllowUnauthenticated "true";
# APT::Periodic::Unattended-Upgrade "1";
APT::Get::AllowUnauthenticated "false";
APT::Get::Assume-Yes "true";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "0";
`)
	if unauth || auto {
		t.Fatalf("expected (false, false) for commented/disabled directives, got (%v, %v)", unauth, auto)
	}
	unauth, auto = parseAPTConfFlags(`
APT::Get::AllowUnauthenticated "true"; // insecure
APT::Periodic::Unattended-Upgrade "1"; # enabled
`)
	if !unauth || !auto {
		t.Fatalf("expected (true, true) for enabled directives, got (%v, %v)", unauth, auto)
	}
	if parseRPMAutoUpdates("# apply_updates = yes\napply_updates = no # off\n") {
		t.Fatal("commented or disabled apply_updates should be false")
	}
	if !parseRPMAutoUpdates("apply_updates = yes # on\n") {
		t.Fatal("enabled apply_updates with inline comment should be true")
	}
	if k, v, ok := splitKV("gpgcheck = 0 # disabled"); !ok || k != "gpgcheck" || v != "0" {
		t.Fatalf("splitKV inline comment = (%q, %q, %v)", k, v, ok)
	}
}

func TestAPKHTTPReposAndPacmanSigLevelTokens(t *testing.T) {
	for _, bad := range []string{
		"http://dl-cdn.alpinelinux.org/alpine/v3.20/main",
		"@edge http://dl-cdn.alpinelinux.org/alpine/edge/main",
	} {
		if !isAPKInsecureHTTPRepo(bad) {
			t.Fatalf("expected insecure HTTP APK repo for %q", bad)
		}
	}
	for _, ok := range []string{
		"https://dl-cdn.alpinelinux.org/alpine/v3.20/main",
		"@edge https://dl-cdn.alpinelinux.org/alpine/edge/main",
		"# http://dl-cdn.alpinelinux.org/alpine/v3.20/main",
	} {
		if isAPKInsecureHTTPRepo(ok) {
			t.Fatalf("unexpected insecure HTTP APK repo for %q", ok)
		}
	}
	for _, bad := range []string{"Never", "PackageTrustAll", "Optional TrustAll", "DatabaseNever"} {
		if !isPacmanInsecureSigLevel(bad) {
			t.Fatalf("expected insecure Pacman SigLevel for %q", bad)
		}
	}
	if isPacmanInsecureSigLevel("Required DatabaseOptional") {
		t.Fatal("Required DatabaseOptional must not be flagged as insecure")
	}
}

func TestParseDeb822SourcesCRLFMultilineAndAllowInsecure(t *testing.T) {
	raw := "Types: deb\r\n" +
		"URIs: https://deb.example.com\r\n" +
		"Enabled: no\r\n" +
		"\r\n" +
		"Types: deb\r\n" +
		"URIs:\r\n" +
		" http://insecure.example.com/ubuntu\r\n" +
		"Allow-Insecure: yes\r\n"
	repos, unsigned, http := parseDeb822Sources(raw)
	if repos != 1 || unsigned != 1 || http != 1 {
		t.Fatalf("parseDeb822Sources = (repos=%d, unsigned=%d, http=%d), want (1, 1, 1)", repos, unsigned, http)
	}
}

func TestParseDPKGAndAPKSourceVersionDefaulting(t *testing.T) {
	dpkgs := parseDPKGStatus("Package: libssl3\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3\nSource: openssl\n\n"+
		"Package: fake-pkg\nStatus: deinstall ok installed\nVersion: 1.0\n\n", "ubuntu", "24.04")
	if len(dpkgs) != 1 {
		t.Fatalf("expected 1 installed dpkg package, got %+v", dpkgs)
	}
	if dpkgs[0].Source != "openssl" || dpkgs[0].SourceVersion != "3.0.13-0ubuntu3" {
		t.Fatalf("expected SourceVersion defaulted from Version, got %+v", dpkgs[0])
	}
	apks := parseAPKInstalled("P:libssl3\nV:3.3.1-r3\nA:x86_64\no:openssl\n\n", "alpine", "3.20")
	if len(apks) != 1 || apks[0].Source != "openssl" || apks[0].SourceVersion != "3.3.1-r3" {
		t.Fatalf("expected APK SourceVersion defaulted from Version, got %+v", apks)
	}
}
