package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestRenderCycloneDXSBOM(t *testing.T) {
	snap := domain.Snapshot{
		ScannerVersion: "0.6.0",
		Completed:      time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
		Host:           domain.Host{Distribution: "Ubuntu 24.04", Kernel: "6.8.0"},
		Packages: []domain.Package{
			{Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Distro: "ubuntu", Manager: "apt"},
			{Name: "musl", Version: "1.2.5-r0", Arch: "x86_64", Distro: "alpine", Manager: "apk"},
			{Name: "rpm", Version: "4.19.1-1.fc41", Arch: "x86_64", Distro: "fedora", Manager: "rpm"},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2025-0001", Package: "openssl", InstalledVersion: "3.0.13-0ubuntu3", Severity: "high", Summary: "Test vuln"},
		},
	}

	raw, err := RenderCycloneDX(snap)
	if err != nil {
		t.Fatalf("RenderCycloneDX failed: %v", err)
	}
	var bom CycloneDXBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("unexpected BOM header: %+v", bom)
	}
	if len(bom.Components) != 3 {
		t.Fatalf("expected 3 components, got %d", len(bom.Components))
	}
	if !strings.HasPrefix(bom.Components[0].PURL, "pkg:apk/alpine/musl@") {
		t.Fatalf("expected sorted musl apk purl first, got %q", bom.Components[0].PURL)
	}
	if len(bom.Vulnerabilities) != 1 || len(bom.Vulnerabilities[0].Affects) != 1 {
		t.Fatalf("expected vulnerability linked to openssl component, got %+v", bom.Vulnerabilities)
	}
}
