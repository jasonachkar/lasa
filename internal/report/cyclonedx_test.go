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

	// Verify OS fallback, escaped PURL namespace, brew/pypi types, and deterministic vuln ordering.
	cross := domain.Snapshot{
		ScannerVersion: "0.6.0",
		Completed:      time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
		Host:           domain.Host{OS: "darwin"},
		Packages: []domain.Package{
			{Name: "curl", Version: "8.7.1", Distro: "Ubuntu 24.04", Manager: "apt"},
			{Name: "wget", Version: "1.24.5", Manager: "homebrew"},
			{Name: "requests", Version: "2.32.3", Manager: "pip"},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2025-0002", Package: "wget", InstalledVersion: "1.24.5", Severity: "medium"},
			{ID: "CVE-2025-0001", Package: "curl", InstalledVersion: "8.7.1", Severity: "high"},
		},
	}
	rawCross, err := RenderCycloneDX(cross)
	if err != nil {
		t.Fatalf("RenderCycloneDX cross failed: %v", err)
	}
	var cb CycloneDXBOM
	if err := json.Unmarshal(rawCross, &cb); err != nil {
		t.Fatal(err)
	}
	if cb.Metadata.Component.Name != "darwin" {
		t.Fatalf("expected OS fallback darwin, got %q", cb.Metadata.Component.Name)
	}
	if cb.Components[0].PURL != "pkg:deb/ubuntu%2024.04/curl@8.7.1" {
		t.Fatalf("expected escaped distro namespace, got %q", cb.Components[0].PURL)
	}
	if cb.Components[1].PURL != "pkg:pypi/requests@2.32.3" || cb.Components[2].PURL != "pkg:brew/wget@1.24.5" {
		t.Fatalf("unexpected ecosystem PURLs: %q, %q", cb.Components[1].PURL, cb.Components[2].PURL)
	}
	if cb.Vulnerabilities[0].ID != "CVE-2025-0001" {
		t.Fatalf("expected deterministic vuln order, got %+v", cb.Vulnerabilities)
	}
}
