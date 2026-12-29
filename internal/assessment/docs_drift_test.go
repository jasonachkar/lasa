package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A stated control total must match the registry.
func TestDocumentedControlTotalsMatchTheCatalog(t *testing.T) {
	totals := map[string]int{"LINUX": len(CatalogForOS("linux")), "WIN": len(CatalogForOS("windows")), "MACOS": len(CatalogForOS("darwin"))}
	claim := regexp.MustCompile("([0-9][0-9,]*) `LASA-(WIN|MACOS)-\\*` controls")
	pages, _ := filepath.Glob("../../docs/customer/*.md")
	for _, page := range append(pages, "../../README.md", "../../docs-site/src/content/docs/index.mdx") {
		raw, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range claim.FindAllStringSubmatch(string(raw), -1) {
			if n, _ := strconv.Atoi(strings.ReplaceAll(match[1], ",", "")); n != totals[match[2]] {
				t.Errorf("%s claims %s; the catalog has %d", page, match[0], totals[match[2]])
			}
		}
	}
}

// The platform matrix describes exactly what the release workflow builds.
func TestPlatformMatrixMatchesReleaseTargets(t *testing.T) {
	raw, err := os.ReadFile("../../scripts/release/platform-matrix.json")
	if err != nil {
		t.Fatal(err)
	}
	var matrix struct {
		Platforms []struct {
			OS, Arch string
			Enabled  bool
		}
	}
	if err := json.Unmarshal(raw, &matrix); err != nil {
		t.Fatal(err)
	}
	var enabled []string
	for _, p := range matrix.Platforms {
		if p.Enabled {
			enabled = append(enabled, p.OS+"-"+p.Arch)
		}
	}
	want := "linux-amd64 linux-arm64 darwin-arm64 windows-amd64"
	if got := strings.Join(enabled, " "); got != want {
		t.Fatalf("enabled targets %q, released targets %q", got, want)
	}
}
