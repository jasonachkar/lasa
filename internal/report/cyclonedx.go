package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// CycloneDXBOM is a deterministic CycloneDX 1.5 JSON Software Bill of Materials
// generated directly from a LASA Snapshot without external dependencies.
type CycloneDXBOM struct {
	BOMFormat       string                   `json:"bomFormat"`
	SpecVersion     string                   `json:"specVersion"`
	Version         int                      `json:"version"`
	SerialNumber    string                   `json:"serialNumber,omitempty"`
	Metadata        CycloneDXMetadata        `json:"metadata"`
	Components      []CycloneDXComponent     `json:"components"`
	Vulnerabilities []CycloneDXVulnerability `json:"vulnerabilities,omitempty"`
}

type CycloneDXMetadata struct {
	Timestamp string            `json:"timestamp"`
	Tools     []CycloneDXTool   `json:"tools"`
	Component *CycloneDXSubject `json:"component,omitempty"`
}

type CycloneDXTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CycloneDXSubject struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type CycloneDXComponent struct {
	Type    string              `json:"type"`
	BOMRef  string              `json:"bom-ref"`
	Name    string              `json:"name"`
	Version string              `json:"version"`
	PURL    string              `json:"purl,omitempty"`
	Props   []CycloneDXProperty `json:"properties,omitempty"`
}

type CycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CycloneDXVulnerability struct {
	ID          string                   `json:"id"`
	Description string                   `json:"description,omitempty"`
	Ratings     []CycloneDXVulnRating    `json:"ratings,omitempty"`
	Affects     []CycloneDXVulnAffectRef `json:"affects,omitempty"`
}

type CycloneDXVulnRating struct {
	Severity string `json:"severity"`
	Method   string `json:"method,omitempty"`
}

type CycloneDXVulnAffectRef struct {
	Ref string `json:"ref"`
}

// RenderCycloneDX serializes a deterministic CycloneDX 1.5 JSON SBOM from a Snapshot.
func RenderCycloneDX(s domain.Snapshot) ([]byte, error) {
	ts := s.Completed
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	bom := CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: CycloneDXMetadata{
			Timestamp: ts.UTC().Format(time.RFC3339),
			Tools: []CycloneDXTool{
				{Vendor: "SecureObs", Name: "lasa", Version: cdxOrDefault(s.ScannerVersion, domain.Version)},
			},
			Component: &CycloneDXSubject{
				Type:    "operating-system",
				Name:    cdxOrDefault(s.Host.Distribution, cdxOrDefault(s.Host.OS, "linux")),
				Version: s.Host.Kernel,
			},
		},
		Components: []CycloneDXComponent{},
	}

	pkgs := append([]domain.Package(nil), s.Packages...)
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		if pkgs[i].Version != pkgs[j].Version {
			return pkgs[i].Version < pkgs[j].Version
		}
		if pkgs[i].Manager != pkgs[j].Manager {
			return pkgs[i].Manager < pkgs[j].Manager
		}
		if pkgs[i].Arch != pkgs[j].Arch {
			return pkgs[i].Arch < pkgs[j].Arch
		}
		return pkgs[i].Distro < pkgs[j].Distro
	})

	pkgRefs := map[string]string{}
	for _, p := range pkgs {
		purl := buildPURL(p)
		ref := purl
		if ref == "" {
			ref = fmt.Sprintf("pkg:%s/%s@%s", cdxOrDefault(p.Manager, "generic"), p.Name, p.Version)
		}
		pkgRefs[p.Name+"@"+p.Version] = ref
		props := []CycloneDXProperty{
			{Name: "lasa:package_manager", Value: p.Manager},
		}
		if p.Arch != "" {
			props = append(props, CycloneDXProperty{Name: "lasa:arch", Value: p.Arch})
		}
		if p.Distro != "" {
			props = append(props, CycloneDXProperty{Name: "lasa:distro", Value: p.Distro})
		}
		bom.Components = append(bom.Components, CycloneDXComponent{
			Type:    "library",
			BOMRef:  ref,
			Name:    p.Name,
			Version: p.Version,
			PURL:    purl,
			Props:   props,
		})
	}

	vulns := append([]domain.Vulnerability(nil), s.Vulnerabilities...)
	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].ID != vulns[j].ID {
			return vulns[i].ID < vulns[j].ID
		}
		if vulns[i].Package != vulns[j].Package {
			return vulns[i].Package < vulns[j].Package
		}
		return vulns[i].InstalledVersion < vulns[j].InstalledVersion
	})
	for _, v := range vulns {
		cv := CycloneDXVulnerability{
			ID:          v.ID,
			Description: v.Summary,
			Ratings: []CycloneDXVulnRating{
				{Severity: strings.ToLower(v.Severity), Method: cdxOrDefault(v.SeveritySource, "other")},
			},
		}
		if ref, ok := pkgRefs[v.Package+"@"+v.InstalledVersion]; ok {
			cv.Affects = []CycloneDXVulnAffectRef{{Ref: ref}}
		}
		bom.Vulnerabilities = append(bom.Vulnerabilities, cv)
	}

	return json.MarshalIndent(bom, "", "  ")
}

func buildPURL(p domain.Package) string {
	ns := strings.ToLower(strings.TrimSpace(p.Distro))
	name := url.PathEscape(p.Name)
	ver := url.PathEscape(p.Version)
	var typ string
	switch strings.ToLower(p.Manager) {
	case "apt", "dpkg":
		typ = "deb"
		if ns == "" {
			ns = "debian"
		}
	case "rpm", "dnf", "yum", "zypper":
		typ = "rpm"
		if ns == "" {
			ns = "linux"
		}
	case "apk":
		typ = "apk"
		if ns == "" {
			ns = "alpine"
		}
	case "pacman":
		typ = "alpm"
		if ns == "" {
			ns = "arch"
		}
	case "homebrew", "brew":
		typ = "brew"
	case "pip", "pypi":
		typ = "pypi"
	case "npm":
		typ = "npm"
	case "go", "golang":
		typ = "golang"
	default:
		typ = "generic"
	}
	base := fmt.Sprintf("pkg:%s/%s/%s@%s", typ, url.PathEscape(ns), name, ver)
	if ns == "" {
		base = fmt.Sprintf("pkg:%s/%s@%s", typ, name, ver)
	}
	if p.Arch != "" {
		base += "?arch=" + url.QueryEscape(p.Arch)
	}
	return base
}

func cdxOrDefault(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}
