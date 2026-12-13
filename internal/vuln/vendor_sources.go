package vuln

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// VendorStatus classifies an authoritative distribution vendor's security
// determination for a vulnerability against a specific release and package.
type VendorStatus string

const (
	VendorAffected    VendorStatus = "affected"
	VendorFixed       VendorStatus = "fixed"
	VendorNotAffected VendorStatus = "not_affected"
	VendorWillNotFix  VendorStatus = "will_not_fix"
	VendorUnderInvest VendorStatus = "under_investigation"
	VendorWithdrawn   VendorStatus = "withdrawn"
)

// VendorAdvisoryRecord is the normalized output of any distribution-native
// advisory source adapter (Debian Security Tracker, Ubuntu USN/Tracker,
// CSAF 2.0 / VEX for RHEL/Fedora/Rocky/Alma/SUSE/Amazon, Alpine SecDB, Arch).
type VendorAdvisoryRecord struct {
	ID              string       `json:"id"`
	Distro          string       `json:"distro"`
	Release         string       `json:"release"`
	SourcePackage   string       `json:"source_package,omitempty"`
	BinaryPackage   string       `json:"binary_package,omitempty"`
	Arch            string       `json:"arch,omitempty"`
	Status          VendorStatus `json:"status"`
	AffectedVersion string       `json:"affected_version,omitempty"`
	FixedVersion    string       `json:"fixed_version,omitempty"`
	Severity        string       `json:"severity"`
	Published       time.Time    `json:"published,omitempty"`
	Modified        time.Time    `json:"modified,omitempty"`
	Withdrawn       bool         `json:"withdrawn,omitempty"`
	SourceName      string       `json:"source_name"`
	Authenticity    string       `json:"authenticity"` // signed_manifest, https_transport, local_integrity
	Summary         string       `json:"summary,omitempty"`
	References      []string     `json:"references,omitempty"`
}

// SourceAdapter defines the contract implemented by each distribution-native
// security advisory parser.
type SourceAdapter interface {
	Name() string
	Distro() string
	Parse(raw []byte) ([]VendorAdvisoryRecord, error)
}

const maxVendorFeedBytes = 32 << 20

// RegisteredVendorAdapters returns all built-in distribution-native advisory adapters.
func RegisteredVendorAdapters() []SourceAdapter {
	return []SourceAdapter{
		DebianTrackerAdapter{},
		UbuntuTrackerAdapter{},
		CSAFVEXAdapter{DistroID: "rhel"},
		CSAFVEXAdapter{DistroID: "fedora"},
		CSAFVEXAdapter{DistroID: "rocky"},
		CSAFVEXAdapter{DistroID: "almalinux"},
		CSAFVEXAdapter{DistroID: "suse"},
		CSAFVEXAdapter{DistroID: "amazon"},
		AlpineSecDBAdapter{},
		ArchTrackerAdapter{},
	}
}

// DebianTrackerAdapter parses the official Debian Security Tracker JSON schema:
// { "<source_pkg>": { "<CVE-ID>": { "description": "...", "releases": { "<codename>": { "status": "resolved|open|undetermined", "fixed_version": "...", "urgency": "..." } } } } }
type DebianTrackerAdapter struct{}

func (DebianTrackerAdapter) Name() string   { return "debian-security-tracker" }
func (DebianTrackerAdapter) Distro() string { return "debian" }

var debianCodenameToRelease = map[string]string{
	"bullseye": "11",
	"bookworm": "12",
	"trixie":   "13",
	"forky":    "14",
}

func (DebianTrackerAdapter) Parse(raw []byte) ([]VendorAdvisoryRecord, error) {
	if len(raw) > maxVendorFeedBytes {
		return nil, fmt.Errorf("debian tracker payload exceeds %d byte cap", maxVendorFeedBytes)
	}
	var doc map[string]map[string]struct {
		Description string `json:"description"`
		Releases    map[string]struct {
			Status       string `json:"status"`
			FixedVersion string `json:"fixed_version"`
			Urgency      string `json:"urgency"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse debian security tracker: %w", err)
	}
	var out []VendorAdvisoryRecord
	for pkg, cves := range doc {
		for cveID, info := range cves {
			for codename, rel := range info.Releases {
				release := debianCodenameToRelease[strings.ToLower(codename)]
				if release == "" {
					release = codename
				}
				st := VendorAffected
				switch strings.ToLower(rel.Status) {
				case "resolved":
					if rel.FixedVersion == "0" {
						st = VendorNotAffected
					} else {
						st = VendorFixed
					}
				case "undetermined":
					st = VendorUnderInvest
				}
				out = append(out, VendorAdvisoryRecord{
					ID:            cveID,
					Distro:        "debian",
					Release:       release,
					SourcePackage: pkg,
					Status:        st,
					FixedVersion:  rel.FixedVersion,
					Severity:      normalizeVendorSeverity(rel.Urgency),
					SourceName:    "debian-security-tracker",
					Authenticity:  "local_integrity",
					Summary:       info.Description,
				})
			}
		}
	}
	sortVendorRecords(out)
	return out, nil
}

// UbuntuTrackerAdapter parses Ubuntu USN / Security Tracker JSON documents.
type UbuntuTrackerAdapter struct{}

func (UbuntuTrackerAdapter) Name() string   { return "ubuntu-security-tracker" }
func (UbuntuTrackerAdapter) Distro() string { return "ubuntu" }

var ubuntuCodenameToRelease = map[string]string{
	"focal":    "20.04",
	"jammy":    "22.04",
	"noble":    "24.04",
	"oracular": "24.10",
	"plucky":   "25.04",
}

func (UbuntuTrackerAdapter) Parse(raw []byte) ([]VendorAdvisoryRecord, error) {
	if len(raw) > maxVendorFeedBytes {
		return nil, fmt.Errorf("ubuntu tracker payload exceeds %d byte cap", maxVendorFeedBytes)
	}
	var doc struct {
		ID       string   `json:"id"`
		Title    string   `json:"title"`
		Priority string   `json:"priority"`
		CVEs     []string `json:"cves"`
		Releases map[string]struct {
			Sources map[string]struct {
				Version string `json:"version"`
			} `json:"sources"`
			Binaries map[string]struct {
				Version string `json:"version"`
			} `json:"binaries"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse ubuntu advisory: %w", err)
	}
	if doc.ID == "" {
		return nil, fmt.Errorf("ubuntu advisory missing id")
	}
	var out []VendorAdvisoryRecord
	for codename, rel := range doc.Releases {
		release := ubuntuCodenameToRelease[strings.ToLower(codename)]
		if release == "" {
			release = codename
		}
		for srcPkg, info := range rel.Sources {
			out = append(out, VendorAdvisoryRecord{
				ID:            doc.ID,
				Distro:        "ubuntu",
				Release:       release,
				SourcePackage: srcPkg,
				Status:        VendorFixed,
				FixedVersion:  info.Version,
				Severity:      normalizeVendorSeverity(doc.Priority),
				SourceName:    "ubuntu-security-tracker",
				Authenticity:  "local_integrity",
				Summary:       doc.Title,
			})
		}
		for binPkg, info := range rel.Binaries {
			out = append(out, VendorAdvisoryRecord{
				ID:            doc.ID,
				Distro:        "ubuntu",
				Release:       release,
				BinaryPackage: binPkg,
				Status:        VendorFixed,
				FixedVersion:  info.Version,
				Severity:      normalizeVendorSeverity(doc.Priority),
				SourceName:    "ubuntu-security-tracker",
				Authenticity:  "local_integrity",
				Summary:       doc.Title,
			})
		}
	}
	sortVendorRecords(out)
	return out, nil
}

// CSAFVEXAdapter parses OASIS CSAF 2.0 / VEX JSON advisories published by
// Red Hat, Fedora, Rocky Linux, AlmaLinux, SUSE/openSUSE, and Amazon Linux.
type CSAFVEXAdapter struct {
	DistroID string
}

func (a CSAFVEXAdapter) Name() string   { return a.DistroID + "-csaf-vex" }
func (a CSAFVEXAdapter) Distro() string { return a.DistroID }

func (a CSAFVEXAdapter) Parse(raw []byte) ([]VendorAdvisoryRecord, error) {
	if len(raw) > maxVendorFeedBytes {
		return nil, fmt.Errorf("csaf/vex payload exceeds %d byte cap", maxVendorFeedBytes)
	}
	var doc struct {
		Document struct {
			Title    string `json:"title"`
			Tracking struct {
				ID                 string `json:"id"`
				Status             string `json:"status"`
				InitialReleaseDate string `json:"initial_release_date"`
				CurrentReleaseDate string `json:"current_release_date"`
			} `json:"tracking"`
			AggregateSeverity struct {
				Text string `json:"text"`
			} `json:"aggregate_severity"`
		} `json:"document"`
		Vulnerabilities []struct {
			CVE           string `json:"cve"`
			ProductStatus struct {
				Fixed              []string `json:"fixed"`
				KnownAffected      []string `json:"known_affected"`
				KnownNotAffected   []string `json:"known_not_affected"`
				UnderInvestigation []string `json:"under_investigation"`
			} `json:"product_status"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse csaf/vex: %w", err)
	}
	if doc.Document.Tracking.ID == "" {
		return nil, fmt.Errorf("csaf document missing tracking.id")
	}
	pub, _ := time.Parse(time.RFC3339, doc.Document.Tracking.InitialReleaseDate)
	mod, _ := time.Parse(time.RFC3339, doc.Document.Tracking.CurrentReleaseDate)
	sev := normalizeVendorSeverity(doc.Document.AggregateSeverity.Text)
	distro := a.DistroID
	if distro == "" {
		distro = "rhel"
	}

	var out []VendorAdvisoryRecord
	addEntries := func(cve string, items []string, st VendorStatus) {
		id := cve
		if id == "" {
			id = doc.Document.Tracking.ID
		}
		for _, prod := range items {
			rel, pkg, ver := parseCSAFProductToken(prod)
			rec := VendorAdvisoryRecord{
				ID:            id,
				Distro:        distro,
				Release:       rel,
				BinaryPackage: pkg,
				Status:        st,
				Severity:      sev,
				Published:     pub,
				Modified:      mod,
				SourceName:    a.Name(),
				Authenticity:  "local_integrity",
				Summary:       doc.Document.Title,
			}
			if st == VendorFixed {
				rec.FixedVersion = ver
			} else if st == VendorAffected {
				rec.AffectedVersion = ver
			}
			out = append(out, rec)
		}
	}
	for _, v := range doc.Vulnerabilities {
		addEntries(v.CVE, v.ProductStatus.Fixed, VendorFixed)
		addEntries(v.CVE, v.ProductStatus.KnownAffected, VendorAffected)
		addEntries(v.CVE, v.ProductStatus.KnownNotAffected, VendorNotAffected)
		addEntries(v.CVE, v.ProductStatus.UnderInvestigation, VendorUnderInvest)
	}
	sortVendorRecords(out)
	return out, nil
}

// parseCSAFProductToken splits CSAF product strings such as "AppStream-9.4:openssl-0:3.0.7-27.el9.x86_64"
// into (release, package, version).
func parseCSAFProductToken(tok string) (release, pkg, ver string) {
	stream, rest, hasColon := strings.Cut(tok, ":")
	if hasColon {
		for _, seg := range strings.Split(stream, "-") {
			if len(seg) > 0 && seg[0] >= '0' && seg[0] <= '9' {
				release = strings.SplitN(seg, ".", 2)[0]
				break
			}
		}
	} else {
		rest = tok
	}
	// Strip arch suffix if present
	for _, arch := range []string{".x86_64", ".aarch64", ".noarch", ".s390x", ".ppc64le"} {
		rest = strings.TrimSuffix(rest, arch)
	}
	// Split package-epoch:ver-rel or package-ver-rel
	parts := strings.Split(rest, "-")
	if len(parts) >= 3 {
		ver = parts[len(parts)-2] + "-" + parts[len(parts)-1]
		pkg = strings.Join(parts[:len(parts)-2], "-")
	} else {
		pkg = rest
	}
	return release, pkg, ver
}

// AlpineSecDBAdapter parses Alpine Linux SecDB JSON feeds.
type AlpineSecDBAdapter struct{}

func (AlpineSecDBAdapter) Name() string   { return "alpine-secdb" }
func (AlpineSecDBAdapter) Distro() string { return "alpine" }

func (AlpineSecDBAdapter) Parse(raw []byte) ([]VendorAdvisoryRecord, error) {
	if len(raw) > maxVendorFeedBytes {
		return nil, fmt.Errorf("alpine secdb payload exceeds %d byte cap", maxVendorFeedBytes)
	}
	var doc struct {
		DistroVersion string `json:"distroversion"`
		Packages      []struct {
			Pkg struct {
				Name     string              `json:"name"`
				Secfixes map[string][]string `json:"secfixes"`
			} `json:"pkg"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse alpine secdb: %w", err)
	}
	release := strings.TrimPrefix(strings.TrimSpace(doc.DistroVersion), "v")
	var out []VendorAdvisoryRecord
	for _, p := range doc.Packages {
		for fixedVer, cves := range p.Pkg.Secfixes {
			for _, cve := range cves {
				id := strings.Fields(cve)[0]
				st := VendorFixed
				if fixedVer == "0" {
					st = VendorNotAffected
				}
				out = append(out, VendorAdvisoryRecord{
					ID:            id,
					Distro:        "alpine",
					Release:       release,
					BinaryPackage: p.Pkg.Name,
					Status:        st,
					FixedVersion:  fixedVer,
					Severity:      "medium",
					SourceName:    "alpine-secdb",
					Authenticity:  "local_integrity",
				})
			}
		}
	}
	sortVendorRecords(out)
	return out, nil
}

// ArchTrackerAdapter parses Arch Linux Security Tracker JSON feeds.
type ArchTrackerAdapter struct{}

func (ArchTrackerAdapter) Name() string   { return "arch-security-tracker" }
func (ArchTrackerAdapter) Distro() string { return "arch" }

func (ArchTrackerAdapter) Parse(raw []byte) ([]VendorAdvisoryRecord, error) {
	if len(raw) > maxVendorFeedBytes {
		return nil, fmt.Errorf("arch tracker payload exceeds %d byte cap", maxVendorFeedBytes)
	}
	var items []struct {
		Name     string   `json:"name"`
		Packages []string `json:"packages"`
		Status   string   `json:"status"`
		Severity string   `json:"severity"`
		Affected string   `json:"affected"`
		Fixed    string   `json:"fixed"`
		Issues   []string `json:"issues"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parse arch security tracker: %w", err)
	}
	var out []VendorAdvisoryRecord
	for _, it := range items {
		st := VendorAffected
		switch strings.ToLower(it.Status) {
		case "fixed":
			st = VendorFixed
		case "not affected":
			st = VendorNotAffected
		}
		id := it.Name
		if len(it.Issues) > 0 {
			id = it.Issues[0]
		}
		for _, pkg := range it.Packages {
			out = append(out, VendorAdvisoryRecord{
				ID:              id,
				Distro:          "arch",
				Release:         "rolling",
				BinaryPackage:   pkg,
				Status:          st,
				AffectedVersion: it.Affected,
				FixedVersion:    it.Fixed,
				Severity:        normalizeVendorSeverity(it.Severity),
				SourceName:      "arch-security-tracker",
				Authenticity:    "local_integrity",
			})
		}
	}
	sortVendorRecords(out)
	return out, nil
}

// MergeVendorPrecedence combines authoritative vendor advisories with generic
// OSV advisories, guaranteeing that an authoritative vendor determination
// (such as VendorNotAffected or a distribution backported fix version) is
// NEVER overridden by a generic upstream advisory for the same CVE/distro/release/package.
func MergeVendorPrecedence(osvAdvisories []Advisory, vendorRecords []VendorAdvisoryRecord) []Advisory {
	vendorIndex := map[string]VendorAdvisoryRecord{}
	for _, vr := range vendorRecords {
		pkg := strings.ToLower(vr.BinaryPackage)
		if pkg == "" {
			pkg = strings.ToLower(vr.SourcePackage)
		}
		key := strings.ToUpper(vr.ID) + "|" + strings.ToLower(vr.Distro) + "|" + strings.ToLower(vr.Release) + "|" + pkg
		vendorIndex[key] = vr
	}

	out := make([]Advisory, 0, len(osvAdvisories)+len(vendorRecords))
	replaced := map[string]bool{}
	for _, a := range osvAdvisories {
		key := strings.ToUpper(a.ID) + "|" + strings.ToLower(a.Distro) + "|" + strings.ToLower(a.Release) + "|" + strings.ToLower(a.Package)
		if vr, ok := vendorIndex[key]; ok {
			replaced[key] = true
			if vr.Status == VendorNotAffected || vr.Withdrawn {
				// Authoritative vendor says not-affected/withdrawn: suppress generic match.
				continue
			}
			out = append(out, vendorRecordToAdvisory(vr))
			continue
		}
		out = append(out, a)
	}
	for key, vr := range vendorIndex {
		if replaced[key] || vr.Status == VendorNotAffected || vr.Withdrawn {
			continue
		}
		out = append(out, vendorRecordToAdvisory(vr))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		if out[i].Distro != out[j].Distro {
			return out[i].Distro < out[j].Distro
		}
		return out[i].Package < out[j].Package
	})
	return out
}

func vendorRecordToAdvisory(vr VendorAdvisoryRecord) Advisory {
	pkg := vr.BinaryPackage
	if pkg == "" {
		pkg = vr.SourcePackage
	}
	eco := strings.ToUpper(vr.Distro[:1]) + vr.Distro[1:]
	if vr.Release != "" {
		eco += ":" + vr.Release
	}
	adv := Advisory{
		ID:             vr.ID,
		Modified:       vr.Modified,
		Ecosystem:      eco,
		Distro:         strings.ToLower(vr.Distro),
		Release:        vr.Release,
		Package:        pkg,
		FixedVersion:   vr.FixedVersion,
		Severity:       vr.Severity,
		SeveritySource: vr.SourceName,
		AdvisorySource: vr.SourceName,
		Summary:        vr.Summary,
		References:     vr.References,
		Withdrawn:      vr.Withdrawn,
	}
	if vr.FixedVersion != "" && vr.FixedVersion != "0" {
		adv.Ranges = []AffectedRange{{Type: "ECOSYSTEM", Introduced: "0", Fixed: vr.FixedVersion}}
	} else if vr.AffectedVersion != "" {
		adv.Versions = []string{vr.AffectedVersion}
	}
	return adv
}

// SignedAdvisoryManifest binds an AdvisoryDB digest and metadata to a
// cryptographic Ed25519 publisher signature so local integrity (SHA-256) is
// explicitly distinguished from authenticated publisher provenance.
type SignedAdvisoryManifest struct {
	Schema       string    `json:"schema"` // lasa.vulndb-manifest/v1
	SHA256       string    `json:"sha256"`
	UpdatedAt    time.Time `json:"updated_at"`
	Publisher    string    `json:"publisher"`
	KeyID        string    `json:"key_id"`
	SignatureB64 string    `json:"signature_b64"`
}

// CanonicalPayload returns the deterministic byte payload covered by Ed25519 signing.
func (m SignedAdvisoryManifest) CanonicalPayload() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%s|%s",
		m.Schema,
		strings.ToLower(m.SHA256),
		m.UpdatedAt.UTC().Format(time.RFC3339),
		m.Publisher,
		m.KeyID,
	))
}

// VerifySignedAdvisoryManifest cryptographically verifies dbBytes against
// manifest using a trusted Ed25519 public key.
func VerifySignedAdvisoryManifest(dbBytes []byte, manifest SignedAdvisoryManifest, pubKey ed25519.PublicKey) error {
	if manifest.Schema != "lasa.vulndb-manifest/v1" {
		return fmt.Errorf("unsupported advisory manifest schema %q", manifest.Schema)
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key length")
	}
	sum := sha256.Sum256(dbBytes)
	gotHex := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHex, manifest.SHA256) {
		return fmt.Errorf("advisory DB digest mismatch: manifest=%s actual=%s", manifest.SHA256, gotHex)
	}
	sig, err := base64.StdEncoding.DecodeString(manifest.SignatureB64)
	if err != nil {
		return fmt.Errorf("decode manifest signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid Ed25519 signature length %d", len(sig))
	}
	if !ed25519.Verify(pubKey, manifest.CanonicalPayload(), sig) {
		return fmt.Errorf("advisory manifest Ed25519 signature verification failed")
	}
	return nil
}

func normalizeVendorSeverity(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "critical"):
		return "critical"
	case strings.Contains(low, "high"), strings.Contains(low, "important"):
		return "high"
	case strings.Contains(low, "medium"), strings.Contains(low, "moderate"):
		return "medium"
	case strings.Contains(low, "low"), strings.Contains(low, "unimportant"), strings.Contains(low, "negligible"):
		return "low"
	default:
		return "unknown"
	}
}

func sortVendorRecords(recs []VendorAdvisoryRecord) {
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].ID != recs[j].ID {
			return recs[i].ID < recs[j].ID
		}
		if recs[i].Release != recs[j].Release {
			return recs[i].Release < recs[j].Release
		}
		return recs[i].SourcePackage+recs[i].BinaryPackage < recs[j].SourcePackage+recs[j].BinaryPackage
	})
}
