package vuln

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	// AppleAdvisorySchemaVersion identifies LASA's normalized Apple advisory DB schema.
	AppleAdvisorySchemaVersion = "lasa.apple-advisories/v1"
	// MaxAppleAdvisoryBytes bounds untrusted Apple advisory JSON ingestion to 16 MiB.
	MaxAppleAdvisoryBytes = 16 << 20
	// MaxAppleAdvisoryEntries bounds parsed Apple advisory count.
	MaxAppleAdvisoryEntries = 50000
)

// MacOSVersion represents a parsed macOS version, Apple build identifier,
// optional Rapid Security Response (RSR) suffix (e.g. "15.2 (a)"), and arch.
type MacOSVersion struct {
	Major                 int    `json:"major"`
	Minor                 int    `json:"minor"`
	Patch                 int    `json:"patch"`
	Build                 string `json:"build,omitempty"`
	RapidSecurityResponse string `json:"rapid_security_response,omitempty"`
	Arch                  string `json:"arch,omitempty"`
	Raw                   string `json:"raw,omitempty"`
}

// AppleBuild represents a parsed Apple build number (e.g. "24C101" -> Train 24,
// Letter 'C', Sequence 101, optional trailing letter suffix).
type AppleBuild struct {
	Train    int    `json:"train"`
	Letter   byte   `json:"letter"`
	Sequence int    `json:"sequence"`
	Suffix   string `json:"suffix,omitempty"`
	Raw      string `json:"raw,omitempty"`
}

// ParseAppleBuild parses an Apple build string such as "24C101", "23G93", or "24C101a".
func ParseAppleBuild(raw string) (AppleBuild, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return AppleBuild{}, fmt.Errorf("empty apple build string")
	}
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	if i == 0 || i >= len(s) {
		return AppleBuild{}, fmt.Errorf("invalid apple build %q: missing train or release letter", raw)
	}
	train, err := strconv.Atoi(s[:i])
	if err != nil {
		return AppleBuild{}, fmt.Errorf("invalid apple build %q: train %w", raw, err)
	}
	if !isAlpha(s[i]) {
		return AppleBuild{}, fmt.Errorf("invalid apple build %q: expected release letter", raw)
	}
	letter := strings.ToUpper(s[i : i+1])[0]
	i++
	seqStart := i
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	if i == seqStart {
		return AppleBuild{}, fmt.Errorf("invalid apple build %q: missing numeric sequence", raw)
	}
	seq, err := strconv.Atoi(s[seqStart:i])
	if err != nil {
		return AppleBuild{}, fmt.Errorf("invalid apple build %q: sequence %w", raw, err)
	}
	suffix := strings.ToLower(s[i:])
	for j := 0; j < len(suffix); j++ {
		if !isAlpha(suffix[j]) {
			return AppleBuild{}, fmt.Errorf("invalid apple build %q: invalid trailing suffix %q", raw, suffix)
		}
	}
	return AppleBuild{
		Train:    train,
		Letter:   letter,
		Sequence: seq,
		Suffix:   suffix,
		Raw:      s,
	}, nil
}

// CompareAppleBuild compares two Apple build identifiers numerically by train,
// release letter, sequence number, and optional trailing suffix.
func CompareAppleBuild(a, b string) (int, error) {
	pa, err := ParseAppleBuild(a)
	if err != nil {
		return 0, err
	}
	pb, err := ParseAppleBuild(b)
	if err != nil {
		return 0, err
	}
	if pa.Train != pb.Train {
		if pa.Train < pb.Train {
			return -1, nil
		}
		return 1, nil
	}
	if pa.Letter != pb.Letter {
		if pa.Letter < pb.Letter {
			return -1, nil
		}
		return 1, nil
	}
	if pa.Sequence != pb.Sequence {
		if pa.Sequence < pb.Sequence {
			return -1, nil
		}
		return 1, nil
	}
	if pa.Suffix != pb.Suffix {
		if pa.Suffix < pb.Suffix {
			return -1, nil
		}
		return 1, nil
	}
	return 0, nil
}

// ParseMacOSVersion parses a macOS version string (e.g. "15.2", "15.2.1",
// "15.2 (a)") along with optional build, RSR, and architecture fields.
func ParseMacOSVersion(versionStr, buildStr, rsrStr, arch string) (MacOSVersion, error) {
	raw := strings.TrimSpace(versionStr)
	if raw == "" {
		return MacOSVersion{}, fmt.Errorf("empty macOS version string")
	}

	core := raw
	embeddedRSR := ""
	if openIdx := strings.IndexByte(core, '('); openIdx >= 0 {
		closeIdx := strings.IndexByte(core[openIdx:], ')')
		if closeIdx < 0 {
			return MacOSVersion{}, fmt.Errorf("invalid macOS version %q: unclosed RSR parenthesis", versionStr)
		}
		embeddedRSR = normalizeRSRToken(core[openIdx+1 : openIdx+closeIdx])
		if embeddedRSR == "" {
			return MacOSVersion{}, fmt.Errorf("invalid macOS version %q: invalid RSR token", versionStr)
		}
		core = strings.TrimSpace(core[:openIdx] + core[openIdx+closeIdx+1:])
	}

	parts := strings.Split(core, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return MacOSVersion{}, fmt.Errorf("invalid macOS version %q: expected 1 to 3 numeric parts", versionStr)
	}
	var nums [3]int
	for i, p := range parts {
		if p == "" {
			return MacOSVersion{}, fmt.Errorf("invalid macOS version %q: empty component", versionStr)
		}
		for j := 0; j < len(p); j++ {
			if !isDigit(p[j]) {
				return MacOSVersion{}, fmt.Errorf("invalid macOS version %q: non-numeric component %q", versionStr, p)
			}
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return MacOSVersion{}, fmt.Errorf("invalid macOS version %q: component %q out of range", versionStr, p)
		}
		nums[i] = v
	}

	rsr := embeddedRSR
	if strings.TrimSpace(rsrStr) != "" {
		parsedRSR := extractRSRToken(rsrStr)
		if parsedRSR == "" {
			return MacOSVersion{}, fmt.Errorf("invalid Rapid Security Response %q", rsrStr)
		}
		rsr = parsedRSR
	}

	build := strings.TrimSpace(buildStr)
	if build != "" {
		if _, err := ParseAppleBuild(build); err != nil {
			return MacOSVersion{}, err
		}
	}

	return MacOSVersion{
		Major:                 nums[0],
		Minor:                 nums[1],
		Patch:                 nums[2],
		Build:                 build,
		RapidSecurityResponse: rsr,
		Arch:                  normalizeAppleArch(arch),
		Raw:                   raw,
	}, nil
}

// String formats a MacOSVersion including patch (when non-zero) and RSR suffix.
func (v MacOSVersion) String() string {
	base := fmt.Sprintf("%d.%d", v.Major, v.Minor)
	if v.Patch > 0 {
		base = fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	if v.RapidSecurityResponse != "" {
		base += fmt.Sprintf(" (%s)", v.RapidSecurityResponse)
	}
	return base
}

// CompareMacOSVersion compares two MacOSVersion structs numerically across
// Major, Minor, Patch, RapidSecurityResponse, and (when both present) Apple build.
func CompareMacOSVersion(a, b MacOSVersion) int {
	if c := compareMacOSCore(a, b); c != 0 {
		return c
	}
	if a.RapidSecurityResponse != b.RapidSecurityResponse {
		if a.RapidSecurityResponse < b.RapidSecurityResponse {
			return -1
		}
		return 1
	}
	if a.Build != "" && b.Build != "" {
		if c, err := CompareAppleBuild(a.Build, b.Build); err == nil {
			return c
		}
	}
	return 0
}

func compareMacOSCore(a, b MacOSVersion) int {
	for _, pair := range [][2]int{
		{a.Major, b.Major},
		{a.Minor, b.Minor},
		{a.Patch, b.Patch},
	} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func normalizeRSRToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !isAlpha(s[i]) {
			return ""
		}
	}
	return s
}

func extractRSRToken(raw string) string {
	s := strings.TrimSpace(raw)
	if openIdx := strings.IndexByte(s, '('); openIdx >= 0 {
		if closeIdx := strings.IndexByte(s[openIdx:], ')'); closeIdx > 0 {
			return normalizeRSRToken(s[openIdx+1 : openIdx+closeIdx])
		}
		return ""
	}
	return normalizeRSRToken(s)
}

func normalizeAppleArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "", "universal", "universal2", "all", "any", "noarch":
		return ""
	case "arm64", "aarch64", "apple_silicon", "apple-silicon", "m1", "m2", "m3", "m4":
		return "arm64"
	case "amd64", "x86_64", "x64", "intel":
		return "amd64"
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

// CompareHomebrewVersion compares Homebrew formula/cask and macOS app bundle
// versions, supporting optional epochs (e.g. "1:2.3.4"), bottle revisions
// ("3.4.0_1" > "3.4.0", "3.4.0_10" > "3.4.0_2"), patch levels ("1.2.3p1"),
// trailing release letters ("1.1.1w"), and pre-release tags ("1.2.3-rc1").
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareHomebrewVersion(a, b string) int {
	ea, va, ra := splitHomebrewVersion(a)
	eb, vb, rb := splitHomebrewVersion(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := compareHomebrewCore(va, vb); c != 0 {
		return c
	}
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return 0
}

func splitHomebrewVersion(v string) (epoch int, core string, revision int) {
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "v"), "V")
	if idx := strings.IndexByte(v, ':'); idx > 0 {
		if e, err := strconv.Atoi(v[:idx]); err == nil && e >= 0 {
			epoch = e
			v = v[idx+1:]
		}
	}
	if idx := strings.LastIndexByte(v, '_'); idx > 0 {
		revStr := v[idx+1:]
		if revStr != "" {
			allDigits := true
			for i := 0; i < len(revStr); i++ {
				if !isDigit(revStr[i]) {
					allDigits = false
					break
				}
			}
			if allDigits {
				if r, err := strconv.Atoi(revStr); err == nil && r >= 0 {
					revision = r
					v = v[:idx]
				}
			}
		}
	}
	return epoch, v, revision
}

func compareHomebrewCore(a, b string) int {
	if a == b {
		return 0
	}
	mainA, preA := splitHomebrewPreRelease(a)
	mainB, preB := splitHomebrewPreRelease(b)
	if c := compareHomebrewDotted(mainA, mainB); c != 0 {
		return c
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1 // release > pre-release
	}
	if preB == "" {
		return -1
	}
	return compareHomebrewDotted(preA, preB)
}

func splitHomebrewPreRelease(v string) (main, pre string) {
	if idx := strings.IndexByte(v, '-'); idx > 0 {
		tail := strings.ToLower(v[idx+1:])
		for _, tag := range []string{"alpha", "beta", "rc", "pre", "dev"} {
			if strings.HasPrefix(tail, tag) {
				return v[:idx], tail
			}
		}
	}
	return v, ""
}

func compareHomebrewDotted(a, b string) int {
	pa := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' })
	pb := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' })
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		sa, sb := "0", "0"
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		if sa == sb {
			continue
		}
		na, ta := splitNumTail(sa)
		nb, tb := splitNumTail(sb)
		if na != "" || nb != "" {
			if na == "" {
				na = "0"
			}
			if nb == "" {
				nb = "0"
			}
			if c := compareNumericStrings(na, nb); c != 0 {
				return c
			}
		}
		if ta != tb {
			if c := compareVersionTail(ta, tb); c != 0 {
				return c
			}
		}
	}
	return 0
}

// AppleTrainLifecycle describes support/EOL status for a macOS major version train.
type AppleTrainLifecycle struct {
	Train   string    `json:"train"` // e.g. "12", "13", "14", "15"
	Name    string    `json:"name,omitempty"`
	EOL     bool      `json:"eol"`
	EOLDate time.Time `json:"eol_date,omitempty"`
}

// AppleAdvisory represents a normalized Apple security release or macOS ecosystem advisory.
type AppleAdvisory struct {
	ID                string   `json:"id"`
	CVE               string   `json:"cve,omitempty"`
	AppleHTID         string   `json:"apple_ht_id,omitempty"`
	Product           string   `json:"product"` // macOS, Safari, Xcode, RapidSecurityResponse, Homebrew, AppBundle
	Package           string   `json:"package,omitempty"`
	Train             string   `json:"train,omitempty"` // major macOS train e.g. "14", "15", "14.x"
	Arch              string   `json:"arch,omitempty"`  // arm64, amd64, or empty/universal
	IntroducedVersion string   `json:"introduced_version,omitempty"`
	FixedVersion      string   `json:"fixed_version,omitempty"`
	FixedBuild        string   `json:"fixed_build,omitempty"`
	FixedRSR          string   `json:"fixed_rsr,omitempty"` // e.g. "15.2 (a)"
	Severity          string   `json:"severity"`
	Exploited         bool     `json:"exploited,omitempty"`
	KEV               bool     `json:"kev,omitempty"`
	Withdrawn         bool     `json:"withdrawn,omitempty"`
	Summary           string   `json:"summary,omitempty"`
	References        []string `json:"references,omitempty"`
	AdvisorySource    string   `json:"advisory_source,omitempty"`
}

// AppleAdvisoryDB holds offline Apple security release advisories and train lifecycles.
type AppleAdvisoryDB struct {
	SchemaVersion   string                `json:"schema_version"`
	Source          string                `json:"source"`
	TrustModel      string                `json:"trust_model,omitempty"`
	UpdatedAt       time.Time             `json:"updated_at"`
	SupportedTrains []string              `json:"supported_trains,omitempty"`
	EOLTrains       []string              `json:"eol_trains,omitempty"`
	TrainLifecycles []AppleTrainLifecycle `json:"train_lifecycles,omitempty"`
	Advisories      []AppleAdvisory       `json:"advisories"`
	InvalidRecords  int                   `json:"invalid_records,omitempty"`
}

// ParseAppleAdvisories parses bounded (<= 16 MiB) Apple security release or
// normalized Apple advisory JSON into an AppleAdvisoryDB.
func ParseAppleAdvisories(raw []byte) (AppleAdvisoryDB, error) {
	if len(raw) == 0 {
		return AppleAdvisoryDB{}, fmt.Errorf("empty Apple advisory payload")
	}
	if len(raw) > MaxAppleAdvisoryBytes {
		return AppleAdvisoryDB{}, fmt.Errorf("apple advisory payload exceeds %d-byte limit", MaxAppleAdvisoryBytes)
	}

	var doc struct {
		SchemaVersion   string                `json:"schema_version"`
		Source          string                `json:"source"`
		TrustModel      string                `json:"trust_model"`
		UpdatedAt       time.Time             `json:"updated_at"`
		SupportedTrains []string              `json:"supported_trains"`
		EOLTrains       []string              `json:"eol_trains"`
		TrainLifecycles []AppleTrainLifecycle `json:"train_lifecycles"`
		Advisories      []AppleAdvisory       `json:"advisories"`
		Releases        []appleReleaseEntry   `json:"releases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return AppleAdvisoryDB{}, fmt.Errorf("decode Apple advisories: %w", err)
	}

	db := AppleAdvisoryDB{
		SchemaVersion:   doc.SchemaVersion,
		Source:          doc.Source,
		TrustModel:      doc.TrustModel,
		UpdatedAt:       doc.UpdatedAt,
		SupportedTrains: normalizeTrainList(doc.SupportedTrains),
		EOLTrains:       normalizeTrainList(doc.EOLTrains),
		TrainLifecycles: doc.TrainLifecycles,
	}
	if db.SchemaVersion == "" {
		db.SchemaVersion = AppleAdvisorySchemaVersion
	}
	if db.Source == "" {
		db.Source = "apple-security-releases"
	}

	switch {
	case len(doc.Advisories) > 0:
		if len(doc.Advisories) > MaxAppleAdvisoryEntries {
			return AppleAdvisoryDB{}, fmt.Errorf("apple advisory count %d exceeds %d entry cap", len(doc.Advisories), MaxAppleAdvisoryEntries)
		}
		for _, adv := range doc.Advisories {
			norm, ok := normalizeAppleAdvisory(adv, db.Source)
			if !ok {
				db.InvalidRecords++
				continue
			}
			db.Advisories = append(db.Advisories, norm)
		}
	case len(doc.Releases) > 0:
		for _, rel := range doc.Releases {
			for _, cve := range rel.CVEs {
				if len(db.Advisories) >= MaxAppleAdvisoryEntries {
					return AppleAdvisoryDB{}, fmt.Errorf("apple release advisory count exceeds %d entry cap", MaxAppleAdvisoryEntries)
				}
				var refs []string
				if rel.URL != "" {
					refs = []string{rel.URL}
				}
				adv := AppleAdvisory{
					ID:             cve.ID,
					CVE:            cve.ID,
					AppleHTID:      rel.AdvisoryID,
					Product:        rel.Product,
					Package:        rel.Package,
					Train:          rel.Train,
					Arch:           rel.Arch,
					FixedVersion:   rel.Version,
					FixedBuild:     rel.Build,
					FixedRSR:       rel.RSR,
					Severity:       cve.Severity,
					Exploited:      cve.Exploited,
					Summary:        cve.Summary,
					References:     refs,
					AdvisorySource: db.Source,
				}
				norm, ok := normalizeAppleAdvisory(adv, db.Source)
				if !ok {
					db.InvalidRecords++
					continue
				}
				db.Advisories = append(db.Advisories, norm)
			}
		}
	default:
		return AppleAdvisoryDB{}, fmt.Errorf("apple advisory payload contains neither advisories nor releases")
	}

	return db, nil
}

type appleReleaseEntry struct {
	AdvisoryID string `json:"advisory_id"`
	Product    string `json:"product"`
	Package    string `json:"package"`
	Train      string `json:"train"`
	Version    string `json:"version"`
	Build      string `json:"build"`
	RSR        string `json:"rsr"`
	Arch       string `json:"arch"`
	URL        string `json:"url"`
	CVEs       []struct {
		ID        string `json:"id"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Exploited bool   `json:"exploited"`
	} `json:"cves"`
}

func normalizeAppleAdvisory(adv AppleAdvisory, defaultSource string) (AppleAdvisory, bool) {
	adv.CVE = strings.ToUpper(strings.TrimSpace(adv.CVE))
	adv.ID = strings.TrimSpace(adv.ID)
	if adv.ID == "" {
		adv.ID = adv.CVE
	}
	if adv.ID == "" {
		return AppleAdvisory{}, false
	}
	if adv.CVE == "" && strings.HasPrefix(strings.ToUpper(adv.ID), "CVE-") {
		adv.CVE = strings.ToUpper(adv.ID)
	}
	adv.Product = normalizeAppleProduct(adv.Product)
	if adv.Product == "" {
		return AppleAdvisory{}, false
	}
	adv.Package = strings.TrimSpace(adv.Package)
	adv.Train = normalizeMacOSTrain(adv.Train)
	adv.Arch = normalizeAppleArch(adv.Arch)
	adv.Severity = normalizeVendorSeverity(adv.Severity)
	adv.FixedVersion = strings.TrimSpace(adv.FixedVersion)
	adv.FixedBuild = strings.TrimSpace(adv.FixedBuild)
	adv.FixedRSR = strings.TrimSpace(adv.FixedRSR)
	if adv.AdvisorySource == "" {
		adv.AdvisorySource = defaultSource
	}
	if adv.FixedBuild != "" {
		if _, err := ParseAppleBuild(adv.FixedBuild); err != nil {
			return AppleAdvisory{}, false
		}
	}
	if adv.FixedRSR != "" {
		if _, err := ParseMacOSVersion(adv.FixedRSR, "", "", ""); err != nil {
			return AppleAdvisory{}, false
		}
	}
	if (adv.Product == "macos" || adv.Product == "rapidsecurityresponse") && adv.FixedVersion != "" {
		mv, err := ParseMacOSVersion(adv.FixedVersion, "", "", "")
		if err != nil {
			return AppleAdvisory{}, false
		}
		if adv.Train == "" {
			adv.Train = strconv.Itoa(mv.Major)
		}
	}
	return adv, true
}

func normalizeAppleProduct(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "macos", "mac os", "osx", "os x", "darwin":
		return "macos"
	case "safari":
		return "safari"
	case "xcode", "xcode command line tools":
		return "xcode"
	case "rapidsecurityresponse", "rapid_security_response", "rsr":
		return "rapidsecurityresponse"
	case "homebrew", "brew", "homebrew-formula", "homebrew-cask":
		return "homebrew"
	case "appbundle", "app_bundle", "app", "application":
		return "appbundle"
	default:
		return ""
	}
}

func normalizeMacOSTrain(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "" {
		return ""
	}
	t = strings.TrimSuffix(t, ".x")
	if idx := strings.IndexByte(t, '.'); idx > 0 {
		t = t[:idx]
	}
	return t
}

func normalizeTrainList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, t := range in {
		nt := normalizeMacOSTrain(t)
		if nt == "" {
			continue
		}
		if _, ok := seen[nt]; !ok {
			seen[nt] = struct{}{}
			out = append(out, nt)
		}
	}
	sort.Strings(out)
	return out
}

// AppleAppBundle describes an installed macOS .app bundle from read-only Info.plist inventory.
type AppleAppBundle struct {
	BundleID     string `json:"bundle_id"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	ShortVersion string `json:"short_version,omitempty"`
	Arch         string `json:"arch,omitempty"`
}

// MacOSHostInventory captures read-only macOS OS/build/RSR, Safari, Xcode,
// Homebrew, and App Bundle inventory for offline vulnerability matching.
type MacOSHostInventory struct {
	ProductVersion        string           `json:"product_version"` // e.g. "15.2" or "15.2 (a)"
	BuildVersion          string           `json:"build_version"`   // e.g. "24C101"
	RapidSecurityResponse string           `json:"rapid_security_response,omitempty"`
	Arch                  string           `json:"arch,omitempty"` // arm64, amd64
	SafariVersion         string           `json:"safari_version,omitempty"`
	XcodeVersion          string           `json:"xcode_version,omitempty"`
	HomebrewPackages      []domain.Package `json:"homebrew_packages,omitempty"`
	AppBundles            []AppleAppBundle `json:"app_bundles,omitempty"`
	Now                   time.Time        `json:"now,omitempty"`
	MaxAge                time.Duration    `json:"max_age,omitempty"`
}

// MacOSMatchReport contains matched macOS/Apple vulnerabilities along with
// explicit coverage, RSR resolution, and EOL train status flags.
type MacOSMatchReport struct {
	Vulnerabilities     []domain.Vulnerability `json:"vulnerabilities,omitempty"`
	Status              domain.ControlStatus   `json:"status"`
	Confidence          string                 `json:"confidence"`
	Inconclusive        bool                   `json:"inconclusive"`
	InconclusiveReasons []string               `json:"inconclusive_reasons,omitempty"`
	EOLDetected         bool                   `json:"eol_detected"`
	EOLReason           string                 `json:"eol_reason,omitempty"`
	DBStatus            domain.VulnDBStatus    `json:"db_status"`
	ParsedVersion       *MacOSVersion          `json:"parsed_version,omitempty"`
	ResolvedByRSR       map[string]string      `json:"resolved_by_rsr,omitempty"`
	ExploitedCount      int                    `json:"exploited_count,omitempty"`
	EvaluatedAdvisories int                    `json:"evaluated_advisories"`
	SkippedAdvisories   int                    `json:"skipped_advisories,omitempty"`
}

// MatchMacOS matches a macOS host inventory against an offline AppleAdvisoryDB.
// Missing macOS version/build, stale advisory DB, or EOL macOS major train are
// explicitly flagged and never produce a false PASS.
func MatchMacOS(host MacOSHostInventory, db AppleAdvisoryDB) MacOSMatchReport {
	now := host.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxAge := host.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}

	report := MacOSMatchReport{
		Confidence:    "high",
		ResolvedByRSR: map[string]string{},
		DBStatus:      evaluateAppleDBStatus(db, now, maxAge),
	}

	markInconclusive := func(reason string) {
		report.Inconclusive = true
		report.Confidence = "low"
		for _, existing := range report.InconclusiveReasons {
			if existing == reason {
				return
			}
		}
		report.InconclusiveReasons = append(report.InconclusiveReasons, reason)
	}

	if !report.DBStatus.Available {
		markInconclusive(report.DBStatus.Reason)
		report.Status = domain.ControlUnknown
		return report
	}
	if report.DBStatus.Stale || report.DBStatus.FutureTimestamp {
		markInconclusive(report.DBStatus.Reason)
	}
	if report.DBStatus.Partial {
		markInconclusive(report.DBStatus.Reason)
	}

	hostArch := normalizeAppleArch(host.Arch)
	var parsedVer *MacOSVersion
	if strings.TrimSpace(host.ProductVersion) == "" {
		markInconclusive("macOS product version is missing; OS vulnerability state cannot be verified")
	} else {
		mv, err := ParseMacOSVersion(host.ProductVersion, host.BuildVersion, host.RapidSecurityResponse, hostArch)
		if err != nil {
			// If build failed to parse, try parsing version alone while flagging build inconclusive.
			if mvNoBuild, err2 := ParseMacOSVersion(host.ProductVersion, "", host.RapidSecurityResponse, hostArch); err2 == nil {
				parsedVer = &mvNoBuild
				report.ParsedVersion = parsedVer
				markInconclusive(fmt.Sprintf("macOS build version %q is invalid: %v", host.BuildVersion, err))
			} else {
				markInconclusive(fmt.Sprintf("macOS version %q could not be parsed: %v", host.ProductVersion, err2))
			}
		} else {
			parsedVer = &mv
			report.ParsedVersion = parsedVer
			if mv.Build == "" {
				markInconclusive("macOS build version is missing; build-level security disambiguation is incomplete")
			}
		}
	}

	if parsedVer != nil {
		if eol, reason := checkMacOSEOL(parsedVer.Major, db, now); eol {
			report.EOLDetected = true
			report.EOLReason = reason
			markInconclusive(reason)
		}
	}

	brewByName := map[string][]domain.Package{}
	for _, pkg := range host.HomebrewPackages {
		key := strings.ToLower(strings.TrimSpace(pkg.Name))
		if key != "" {
			brewByName[key] = append(brewByName[key], pkg)
		}
	}
	appsByKey := map[string][]AppleAppBundle{}
	for _, app := range host.AppBundles {
		if id := strings.ToLower(strings.TrimSpace(app.BundleID)); id != "" {
			appsByKey[id] = append(appsByKey[id], app)
		}
		if name := strings.ToLower(strings.TrimSpace(app.Name)); name != "" {
			appsByKey[name] = append(appsByKey[name], app)
		}
	}

	seen := map[string]struct{}{}
	addVuln := func(v domain.Vulnerability) {
		dedupKey := v.ID + "|" + v.Package + "|" + v.InstalledVersion
		if _, dup := seen[dedupKey]; dup {
			return
		}
		seen[dedupKey] = struct{}{}
		if v.KnownExploited {
			report.ExploitedCount++
		}
		report.Vulnerabilities = append(report.Vulnerabilities, v)
	}

	for _, rawAdv := range db.Advisories {
		if rawAdv.Withdrawn {
			report.SkippedAdvisories++
			continue
		}
		adv, ok := normalizeAppleAdvisory(rawAdv, db.Source)
		if !ok {
			report.SkippedAdvisories++
			continue
		}
		if adv.Arch != "" && hostArch != "" && adv.Arch != hostArch {
			report.SkippedAdvisories++
			continue
		}

		switch adv.Product {
		case "macos", "rapidsecurityresponse":
			if parsedVer == nil {
				report.SkippedAdvisories++
				continue
			}
			hostTrain := strconv.Itoa(parsedVer.Major)
			if adv.Train != "" && adv.Train != hostTrain {
				report.SkippedAdvisories++
				continue
			}
			report.EvaluatedAdvisories++

			if adv.IntroducedVersion != "" {
				if introVer, err := ParseMacOSVersion(adv.IntroducedVersion, "", "", ""); err == nil {
					if compareMacOSCore(*parsedVer, introVer) < 0 {
						continue
					}
				}
			}

			// Check Rapid Security Response (RSR) resolution before requiring next point release.
			if adv.FixedRSR != "" {
				if rsrTarget, err := ParseMacOSVersion(adv.FixedRSR, "", "", ""); err == nil {
					if compareMacOSCore(*parsedVer, rsrTarget) == 0 &&
						parsedVer.RapidSecurityResponse != "" &&
						parsedVer.RapidSecurityResponse >= rsrTarget.RapidSecurityResponse {
						report.ResolvedByRSR[applePrimaryID(adv)] = parsedVer.String()
						continue
					}
				}
			}

			affected, state, reason := evaluateMacOSOSAdvisory(adv, *parsedVer)
			if !affected {
				continue
			}
			if state == RuntimeExposureUnknown {
				markInconclusive(reason)
			}
			installedDesc := parsedVer.String()
			if parsedVer.Build != "" {
				installedDesc += " (" + parsedVer.Build + ")"
			}
			fixedDesc := adv.FixedVersion
			if adv.FixedBuild != "" {
				if fixedDesc != "" {
					fixedDesc += " (" + adv.FixedBuild + ")"
				} else {
					fixedDesc = adv.FixedBuild
				}
			}
			if adv.FixedRSR != "" && fixedDesc == "" {
				fixedDesc = adv.FixedRSR
			}
			addVuln(buildAppleVuln(adv, "macOS", installedDesc, fixedDesc, state, []string{reason}))

		case "safari":
			if strings.TrimSpace(host.SafariVersion) == "" {
				report.SkippedAdvisories++
				continue
			}
			report.EvaluatedAdvisories++
			if adv.IntroducedVersion != "" && CompareHomebrewVersion(host.SafariVersion, adv.IntroducedVersion) < 0 {
				continue
			}
			if adv.FixedVersion != "" && CompareHomebrewVersion(host.SafariVersion, adv.FixedVersion) >= 0 {
				continue
			}
			addVuln(buildAppleVuln(adv, "Safari", host.SafariVersion, adv.FixedVersion, RuntimeInstalled,
				[]string{fmt.Sprintf("safari_version=%s_below_fixed=%s", host.SafariVersion, adv.FixedVersion)}))

		case "xcode":
			if strings.TrimSpace(host.XcodeVersion) == "" {
				report.SkippedAdvisories++
				continue
			}
			report.EvaluatedAdvisories++
			if adv.IntroducedVersion != "" && CompareHomebrewVersion(host.XcodeVersion, adv.IntroducedVersion) < 0 {
				continue
			}
			if adv.FixedVersion != "" && CompareHomebrewVersion(host.XcodeVersion, adv.FixedVersion) >= 0 {
				continue
			}
			addVuln(buildAppleVuln(adv, "Xcode", host.XcodeVersion, adv.FixedVersion, RuntimeInstalled,
				[]string{fmt.Sprintf("xcode_version=%s_below_fixed=%s", host.XcodeVersion, adv.FixedVersion)}))

		case "homebrew":
			pkgKey := strings.ToLower(adv.Package)
			pkgs := brewByName[pkgKey]
			if len(pkgs) == 0 {
				report.SkippedAdvisories++
				continue
			}
			for _, pkg := range pkgs {
				pkgArch := normalizeAppleArch(pkg.Arch)
				if adv.Arch != "" && pkgArch != "" && adv.Arch != pkgArch {
					continue
				}
				if strings.TrimSpace(pkg.Version) == "" || strings.EqualFold(strings.TrimSpace(pkg.Version), "unknown") {
					markInconclusive(fmt.Sprintf("Homebrew package %q version is missing", pkg.Name))
					continue
				}
				report.EvaluatedAdvisories++
				if adv.IntroducedVersion != "" && CompareHomebrewVersion(pkg.Version, adv.IntroducedVersion) < 0 {
					continue
				}
				if adv.FixedVersion != "" && CompareHomebrewVersion(pkg.Version, adv.FixedVersion) >= 0 {
					continue
				}
				addVuln(buildAppleVuln(adv, pkg.Name, pkg.Version, adv.FixedVersion, RuntimeInstalled,
					[]string{fmt.Sprintf("homebrew_version=%s_below_fixed=%s", pkg.Version, adv.FixedVersion)}))
			}

		case "appbundle":
			appKey := strings.ToLower(adv.Package)
			apps := appsByKey[appKey]
			if len(apps) == 0 {
				report.SkippedAdvisories++
				continue
			}
			for _, app := range apps {
				appArch := normalizeAppleArch(app.Arch)
				if adv.Arch != "" && appArch != "" && adv.Arch != appArch {
					continue
				}
				ver := strings.TrimSpace(app.ShortVersion)
				if ver == "" {
					ver = strings.TrimSpace(app.Version)
				}
				if ver == "" {
					markInconclusive(fmt.Sprintf("macOS app bundle %q version is missing", app.Name))
					continue
				}
				report.EvaluatedAdvisories++
				if adv.IntroducedVersion != "" && CompareHomebrewVersion(ver, adv.IntroducedVersion) < 0 {
					continue
				}
				if adv.FixedVersion != "" && CompareHomebrewVersion(ver, adv.FixedVersion) >= 0 {
					continue
				}
				pkgName := app.Name
				if pkgName == "" {
					pkgName = app.BundleID
				}
				addVuln(buildAppleVuln(adv, pkgName, ver, adv.FixedVersion, RuntimeInstalled,
					[]string{fmt.Sprintf("app_bundle_version=%s_below_fixed=%s", ver, adv.FixedVersion)}))
			}
		}
	}

	sortCrossPlatformVulns(report.Vulnerabilities)

	switch {
	case len(report.Vulnerabilities) > 0 || report.EOLDetected:
		report.Status = domain.ControlFail
	case report.Inconclusive:
		report.Status = domain.ControlUnknown
	default:
		report.Status = domain.ControlPass
	}
	return report
}

func evaluateMacOSOSAdvisory(adv AppleAdvisory, host MacOSVersion) (affected bool, runtimeState string, reason string) {
	if adv.FixedVersion != "" {
		fixedVer, err := ParseMacOSVersion(adv.FixedVersion, adv.FixedBuild, "", "")
		if err != nil {
			return true, RuntimeExposureUnknown, fmt.Sprintf("unparseable advisory fixed_version %q", adv.FixedVersion)
		}
		coreCmp := compareMacOSCore(host, fixedVer)
		if coreCmp > 0 {
			return false, "", ""
		}
		if coreCmp < 0 {
			return true, RuntimeInstalled, fmt.Sprintf("macos_version=%s_below_fixed=%s", host.String(), fixedVer.String())
		}
		// Same Major.Minor.Patch: disambiguate using build number or RSR.
		if adv.FixedBuild != "" {
			return evaluateAppleBuildFix(host.Build, adv.FixedBuild)
		}
		if adv.FixedRSR != "" {
			if rsrTarget, err := ParseMacOSVersion(adv.FixedRSR, "", "", ""); err == nil && compareMacOSCore(host, rsrTarget) == 0 {
				return true, RuntimeInstalled, fmt.Sprintf("missing_rapid_security_response=%s", adv.FixedRSR)
			}
		}
		return false, "", ""
	}
	if adv.FixedBuild != "" {
		return evaluateAppleBuildFix(host.Build, adv.FixedBuild)
	}
	return true, RuntimeInstalled, "no_apple_fix_release_available"
}

func evaluateAppleBuildFix(hostBuild, fixedBuild string) (bool, string, string) {
	if hostBuild == "" {
		return true, RuntimeExposureUnknown, fmt.Sprintf("macos_build_missing_cannot_verify_fixed_build=%s", fixedBuild)
	}
	bcmp, err := CompareAppleBuild(hostBuild, fixedBuild)
	if err != nil {
		return true, RuntimeExposureUnknown, fmt.Sprintf("macos_build_comparison_failed=%v", err)
	}
	if bcmp < 0 {
		return true, RuntimeInstalled, fmt.Sprintf("macos_build=%s_below_fixed_build=%s", hostBuild, fixedBuild)
	}
	return false, "", ""
}

func evaluateAppleDBStatus(db AppleAdvisoryDB, now time.Time, maxAge time.Duration) domain.VulnDBStatus {
	if len(db.Advisories) == 0 {
		return domain.VulnDBStatus{
			Available: false,
			Reason:    "offline Apple advisory database is empty or unavailable",
		}
	}
	age := now.UTC().Sub(db.UpdatedAt)
	futureTS := !db.UpdatedAt.IsZero() && age < -MaxClockSkew
	ageHours := int(age.Hours())
	if ageHours < 0 {
		ageHours = 0
	}
	stale := db.UpdatedAt.IsZero() || age > maxAge || futureTS
	partial := db.InvalidRecords > 0
	trustModel := db.TrustModel
	if trustModel == "" {
		trustModel = "local_integrity"
	}
	reason := "offline Apple advisory database loaded"
	switch {
	case futureTS:
		reason = fmt.Sprintf("Apple advisory database updated_at (%s) is in the future beyond %s tolerance", db.UpdatedAt.UTC().Format(time.RFC3339), MaxClockSkew)
	case stale:
		reason = fmt.Sprintf("Apple advisory database is stale (%d hours old; threshold %d hours)", ageHours, int(maxAge.Hours()))
	case partial:
		reason = fmt.Sprintf("Apple advisory database contains %d invalid/unparsed record(s)", db.InvalidRecords)
	}
	return domain.VulnDBStatus{
		Available:       true,
		Stale:           stale,
		FutureTimestamp: futureTS,
		Partial:         partial,
		Source:          db.Source,
		TrustModel:      trustModel,
		UpdatedAt:       db.UpdatedAt,
		AgeHours:        ageHours,
		AdvisoryCount:   len(db.Advisories),
		InvalidRecords:  db.InvalidRecords,
		DistroCovered:   true,
		Reason:          reason,
	}
}

var defaultMacOSEOLDates = map[int]struct {
	name    string
	eolDate time.Time
}{
	10: {name: "OS X / macOS 10.x", eolDate: time.Date(2022, 11, 30, 0, 0, 0, 0, time.UTC)},
	11: {name: "macOS Big Sur", eolDate: time.Date(2023, 9, 26, 0, 0, 0, 0, time.UTC)},
	12: {name: "macOS Monterey", eolDate: time.Date(2024, 9, 16, 0, 0, 0, 0, time.UTC)},
	13: {name: "macOS Ventura", eolDate: time.Date(2025, 9, 15, 0, 0, 0, 0, time.UTC)},
}

func checkMacOSEOL(major int, db AppleAdvisoryDB, now time.Time) (bool, string) {
	train := strconv.Itoa(major)
	for _, eolT := range db.EOLTrains {
		if normalizeMacOSTrain(eolT) == train {
			return true, fmt.Sprintf("macOS %s is an end-of-life (EOL) train and no longer receives Apple security updates", train)
		}
	}
	for _, lc := range db.TrainLifecycles {
		if normalizeMacOSTrain(lc.Train) == train {
			if lc.EOL || (!lc.EOLDate.IsZero() && now.UTC().After(lc.EOLDate)) {
				label := lc.Name
				if label == "" {
					label = "macOS " + train
				}
				return true, fmt.Sprintf("%s (train %s) is end-of-life (EOL) and no longer receives Apple security updates", label, train)
			}
			return false, ""
		}
	}
	if len(db.SupportedTrains) > 0 {
		for _, sup := range db.SupportedTrains {
			if normalizeMacOSTrain(sup) == train {
				return false, ""
			}
		}
		return true, fmt.Sprintf("macOS %s is not in the supported macOS trains (%s) and is treated as end-of-life (EOL)", train, strings.Join(db.SupportedTrains, ", "))
	}
	if info, ok := defaultMacOSEOLDates[major]; ok && now.UTC().After(info.eolDate) {
		return true, fmt.Sprintf("%s (macOS %d) reached end-of-life on %s and no longer receives security updates", info.name, major, info.eolDate.Format("2006-01-02"))
	}
	return false, ""
}

func applePrimaryID(adv AppleAdvisory) string {
	if adv.CVE != "" {
		return adv.CVE
	}
	return adv.ID
}

func buildAppleVuln(adv AppleAdvisory, pkg, installedVer, fixedVer, runtimeState string, reasons []string) domain.Vulnerability {
	exploited := adv.Exploited || adv.KEV
	score := baseSeverityScore(adv.Severity)
	ctxReasons := append([]string{fmt.Sprintf("advisory_severity=%s", adv.Severity)}, reasons...)
	if exploited {
		score += 25
		ctxReasons = append(ctxReasons, "exploited_in_the_wild_or_kev")
	}
	if score > 100 {
		score = 100
	}
	eco := "macOS"
	switch adv.Product {
	case "macos", "rapidsecurityresponse":
		if adv.Train != "" {
			eco = "macOS:" + adv.Train
		}
	case "homebrew":
		eco = "Homebrew"
	case "safari":
		eco = "Apple:Safari"
	case "xcode":
		eco = "Apple:Xcode"
	case "appbundle":
		eco = "macOS:AppBundle"
	}
	return domain.Vulnerability{
		ID:               applePrimaryID(adv),
		Package:          pkg,
		InstalledVersion: installedVer,
		FixedVersion:     fixedVer,
		Distro:           "macos",
		Ecosystem:        eco,
		Severity:         adv.Severity,
		SeveritySource:   adv.AdvisorySource,
		AdvisorySource:   adv.AdvisorySource,
		Summary:          adv.Summary,
		References:       adv.References,
		Remediation:      appleRemediation(adv, pkg, fixedVer),
		ContextPriority:  score,
		RuntimeState:     runtimeState,
		KnownExploited:   exploited,
		ContextReasons:   ctxReasons,
	}
}

func appleRemediation(adv AppleAdvisory, pkg, fixedVer string) string {
	switch adv.Product {
	case "homebrew":
		if fixedVer != "" {
			return fmt.Sprintf("Upgrade %s via Homebrew to %s or later: brew upgrade %s", pkg, fixedVer, pkg)
		}
		return fmt.Sprintf("Upgrade %s via Homebrew: brew upgrade %s", pkg, pkg)
	case "rapidsecurityresponse":
		if adv.FixedRSR != "" {
			return fmt.Sprintf("Install Apple Rapid Security Response %s (or upgrade macOS to %s) via Software Update.", adv.FixedRSR, fixedVer)
		}
		return fmt.Sprintf("Install the latest Apple Rapid Security Response or macOS update (%s).", fixedVer)
	case "macos":
		if fixedVer != "" {
			return fmt.Sprintf("Update macOS to %s or later via System Settings > General > Software Update.", fixedVer)
		}
		return "Apply the latest Apple security update for macOS."
	default:
		if fixedVer != "" {
			return fmt.Sprintf("Update %s to %s or later.", pkg, fixedVer)
		}
		return fmt.Sprintf("Update %s to a patched release.", pkg)
	}
}
