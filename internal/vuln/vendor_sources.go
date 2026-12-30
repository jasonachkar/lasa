package vuln

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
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
	type csafBranch struct {
		Category string `json:"category"`
		Name     string `json:"name"`
		Product  *struct {
			Name      string `json:"name"`
			ProductID string `json:"product_id"`
			Helper    *struct {
				PURL string `json:"purl"`
			} `json:"product_identification_helper"`
		} `json:"product"`
		Branches []csafBranch `json:"branches"`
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
		ProductTree struct {
			Branches        []csafBranch `json:"branches"`
			FullProductName []struct {
				Name      string `json:"name"`
				ProductID string `json:"product_id"`
				Helper    *struct {
					PURL string `json:"purl"`
				} `json:"product_identification_helper"`
			} `json:"full_product_names"`
			Relationships []struct {
				ProductRef          string `json:"product_reference"`
				RelatesToProductRef string `json:"relates_to_product_reference"`
				FullProductName     struct {
					Name      string `json:"name"`
					ProductID string `json:"product_id"`
				} `json:"full_product_name"`
			} `json:"relationships"`
		} `json:"product_tree"`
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

	// Resolve CSAF product_tree product_id -> (release, pkg, ver, arch) via branches,
	// full_product_names, PURLs, and relationships (never relying only on raw ID splitting).
	type resolvedProd struct {
		release string
		pkg     string
		ver     string
		arch    string
	}
	prodMap := map[string]resolvedProd{}
	parsePURL := func(purl string) (pkg, ver, arch string) {
		// e.g. pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64
		rest := purl
		if idx := strings.LastIndex(rest, "/"); idx >= 0 {
			rest = rest[idx+1:]
		}
		if base, query, hasQ := strings.Cut(rest, "?"); hasQ {
			rest = base
			for _, kv := range strings.Split(query, "&") {
				if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, "arch") {
					if dec, err := url.QueryUnescape(v); err == nil {
						arch = dec
					} else {
						arch = v
					}
				}
			}
		}
		pkg, ver, _ = strings.Cut(rest, "@")
		if dec, err := url.PathUnescape(pkg); err == nil {
			pkg = dec
		}
		if dec, err := url.PathUnescape(ver); err == nil {
			ver = dec
		}
		return pkg, ver, arch
	}
	var walkBranch func(brs []csafBranch, curArch string)
	walkBranch = func(brs []csafBranch, curArch string) {
		for _, br := range brs {
			arch := curArch
			if br.Category == "architecture" && br.Name != "" {
				arch = br.Name
			}
			if br.Product != nil && br.Product.ProductID != "" {
				rel, pkg, ver := parseCSAFProductToken(br.Product.ProductID)
				aOut := arch
				if br.Product.Helper != nil && br.Product.Helper.PURL != "" {
					pPkg, pVer, pArch := parsePURL(br.Product.Helper.PURL)
					if pPkg != "" {
						pkg = pPkg
					}
					if pVer != "" {
						ver = pVer
					}
					if pArch != "" {
						aOut = pArch
					}
				}
				prodMap[br.Product.ProductID] = resolvedProd{release: rel, pkg: pkg, ver: ver, arch: aOut}
			}
			if len(br.Branches) > 0 {
				walkBranch(br.Branches, arch)
			}
		}
	}
	walkBranch(doc.ProductTree.Branches, "")
	for _, fp := range doc.ProductTree.FullProductName {
		rel, pkg, ver := parseCSAFProductToken(fp.ProductID)
		arch := ""
		if fp.Helper != nil && fp.Helper.PURL != "" {
			pPkg, pVer, pArch := parsePURL(fp.Helper.PURL)
			if pPkg != "" {
				pkg = pPkg
			}
			if pVer != "" {
				ver = pVer
			}
			arch = pArch
		}
		prodMap[fp.ProductID] = resolvedProd{release: rel, pkg: pkg, ver: ver, arch: arch}
	}
	for _, rel := range doc.ProductTree.Relationships {
		rp := prodMap[rel.ProductRef]
		target := prodMap[rel.RelatesToProductRef]
		rOut := rp
		if rOut.release == "" {
			rOut.release = target.release
		}
		if rOut.release == "" {
			rRel, _, _ := parseCSAFProductToken(rel.RelatesToProductRef + ":x")
			rOut.release = rRel
		}
		if rOut.pkg == "" {
			_, rOut.pkg, rOut.ver = parseCSAFProductToken(rel.FullProductName.ProductID)
		}
		prodMap[rel.FullProductName.ProductID] = rOut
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
			var rel, pkg, ver, arch string
			if rp, ok := prodMap[prod]; ok && rp.pkg != "" {
				rel, pkg, ver, arch = rp.release, rp.pkg, rp.ver, rp.arch
			} else {
				rel, pkg, ver = parseCSAFProductToken(prod)
			}
			rec := VendorAdvisoryRecord{
				ID:            id,
				Distro:        distro,
				Release:       rel,
				BinaryPackage: pkg,
				Arch:          arch,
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
				fields := strings.Fields(cve)
				if len(fields) == 0 {
					continue
				}
				id := fields[0]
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
		var ids []string
		for _, issue := range it.Issues {
			if trimmed := strings.TrimSpace(issue); trimmed != "" {
				ids = append(ids, trimmed)
			}
		}
		if len(ids) == 0 && strings.TrimSpace(it.Name) != "" {
			ids = []string{strings.TrimSpace(it.Name)}
		}
		for _, id := range ids {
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
	}
	sortVendorRecords(out)
	return out, nil
}

// MergeVendorPrecedence combines authoritative vendor advisories with generic
// OSV advisories while preserving multiple records across architectures,
// releases, and product channels. An architecture-specific VendorNotAffected
// record NEVER suppresses a generic vulnerability affecting other architectures,
// and VendorUnderInvest is never treated as confirmed affected or unaffected.
func MergeVendorPrecedence(osvAdvisories []Advisory, vendorRecords []VendorAdvisoryRecord) []Advisory {
	byScope := map[string][]VendorAdvisoryRecord{}
	for _, vr := range vendorRecords {
		pkg := strings.ToLower(vr.BinaryPackage)
		if pkg == "" {
			pkg = strings.ToLower(vr.SourcePackage)
		}
		key := strings.ToUpper(vr.ID) + "|" + strings.ToLower(vr.Distro) + "|" + strings.ToLower(vr.Release) + "|" + pkg
		byScope[key] = append(byScope[key], vr)
	}

	out := make([]Advisory, 0, len(osvAdvisories)+len(vendorRecords))
	handled := map[string]bool{}
	for _, a := range osvAdvisories {
		key := strings.ToUpper(a.ID) + "|" + strings.ToLower(a.Distro) + "|" + strings.ToLower(a.Release) + "|" + strings.ToLower(a.Package)
		vrs, ok := byScope[key]
		if !ok {
			out = append(out, a)
			continue
		}
		handled[key] = true
		// Suppress generic advisory ONLY when ALL vendor records for this exact scope
		// are unconditional (arch-agnostic) VendorNotAffected or Withdrawn.
		allUnconditionallyNotAffected := true
		for _, vr := range vrs {
			if (vr.Status != VendorNotAffected && !vr.Withdrawn) || vr.Arch != "" {
				allUnconditionallyNotAffected = false
			}
			if vr.Status == VendorNotAffected || vr.Withdrawn || vr.Status == VendorUnderInvest {
				continue
			}
			out = append(out, vendorRecordToAdvisory(vr))
		}
		if allUnconditionallyNotAffected {
			continue
		}
		// If vendor only had arch-scoped or under_investigation records, keep generic advisory as fallback.
		hasConcreteVendor := false
		for _, vr := range vrs {
			if vr.Status == VendorFixed || vr.Status == VendorAffected || vr.Status == VendorWillNotFix {
				hasConcreteVendor = true
				break
			}
		}
		if !hasConcreteVendor {
			out = append(out, a)
		}
	}
	for key, vrs := range byScope {
		if handled[key] {
			continue
		}
		for _, vr := range vrs {
			if vr.Status == VendorNotAffected || vr.Withdrawn || vr.Status == VendorUnderInvest {
				continue
			}
			out = append(out, vendorRecordToAdvisory(vr))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		if out[i].Distro != out[j].Distro {
			return out[i].Distro < out[j].Distro
		}
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].FixedVersion < out[j].FixedVersion
	})
	return out
}

func vendorRecordToAdvisory(vr VendorAdvisoryRecord) Advisory {
	pkg := vr.BinaryPackage
	if pkg == "" {
		pkg = vr.SourcePackage
	}
	var eco string
	if vr.Distro != "" {
		eco = strings.ToUpper(vr.Distro[:1]) + vr.Distro[1:]
		if vr.Release != "" {
			eco += ":" + vr.Release
		}
	}
	adv := Advisory{
		ID:             vr.ID,
		Modified:       vr.Modified,
		Ecosystem:      eco,
		Distro:         strings.ToLower(vr.Distro),
		Release:        vr.Release,
		Arch:           vr.Arch,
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
	} else if vr.Status == VendorAffected || vr.Status == VendorWillNotFix {
		// Unfixed / will-not-fix vendor advisory with no fixed version: all
		// installed versions of the package in this distro/release are affected.
		adv.Ranges = []AffectedRange{{Type: "ECOSYSTEM", Introduced: "0"}}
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
