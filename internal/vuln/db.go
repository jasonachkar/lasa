package vuln

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	DBSchemaVersion = "lasa.vulndb/v1"
	DefaultMaxAge   = 7 * 24 * time.Hour
	MaxClockSkew    = 15 * time.Minute
	maxDBBytes      = 64 << 20
)

// AdvisoryDB is the locally cached, integrity-verified offline vulnerability
// database consumed by `lasa scan` without making any network requests.
type AdvisoryDB struct {
	SchemaVersion      string               `json:"schema_version"`
	Source             string               `json:"source"`
	TrustModel         string               `json:"trust_model,omitempty"` // local_integrity, https_transport, signed_manifest
	UpdatedAt          time.Time            `json:"updated_at"`
	Ecosystems         []string             `json:"ecosystems"`
	EcosystemUpdatedAt map[string]time.Time `json:"ecosystem_updated_at,omitempty"`
	InvalidRecords     int                  `json:"invalid_records,omitempty"`
	UnsupportedRanges  int                  `json:"unsupported_ranges,omitempty"`
	WithdrawnCount     int                  `json:"withdrawn_count,omitempty"`
	DuplicateCount     int                  `json:"duplicate_count,omitempty"`
	FeedErrors         []string             `json:"feed_errors,omitempty"`
	Advisories         []Advisory           `json:"advisories"`
}

// Advisory represents a normalized distribution-specific security advisory.
type Advisory struct {
	ID             string          `json:"id"`
	Aliases        []string        `json:"aliases,omitempty"`
	Related        []string        `json:"related,omitempty"`
	Modified       time.Time       `json:"modified,omitempty"`
	Ecosystem      string          `json:"ecosystem"`               // e.g. "Ubuntu:24.04", "Debian:12", "Alpine:v3.20", "Red Hat", "Rocky Linux:9"
	Distro         string          `json:"distro"`                  // normalized lowercase distro id: ubuntu, debian, alpine, rhel, rocky, almalinux, fedora, suse, opensuse, arch, amazon
	Release        string          `json:"release,omitempty"`       // optional release match, e.g. "24.04", "12", "3.20", "9"
	Arch           string          `json:"arch,omitempty"`          // optional architecture restriction (e.g. amd64/x86_64, arm64/aarch64)
	Package        string          `json:"package"`                 // package or source package name
	Ranges         []AffectedRange `json:"ranges,omitempty"`        // version intervals
	Versions       []string        `json:"versions,omitempty"`      // explicit OSV affected version list
	FixedVersion   string          `json:"fixed_version,omitempty"` // summary fixed version
	Severity       string          `json:"severity"`                // critical, high, medium, low, unknown
	SeveritySource string          `json:"severity_source,omitempty"`
	CVSSVector     string          `json:"cvss_vector,omitempty"`
	AdvisorySource string          `json:"advisory_source"`
	Summary        string          `json:"summary,omitempty"`
	References     []string        `json:"references,omitempty"`
	Withdrawn      bool            `json:"withdrawn,omitempty"`
}

// AffectedRange describes an OSV range interval supporting introduced (inclusive),
// fixed (exclusive), last_affected (inclusive), and limit (exclusive).
type AffectedRange struct {
	Type         string `json:"type,omitempty"` // ECOSYSTEM, SEMVER (GIT is explicitly unsupported for package version matching)
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// DefaultDBPath returns the standard local cache path for the offline
// vulnerability database.
func DefaultDBPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "lasa", "vulndb.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "lasa", "vulndb.json")
	}
	return "/var/cache/lasa/vulndb.json"
}

// LoadDB reads and validates a local advisory database file. If a `.sha256`
// integrity sidecar exists alongside the file, its digest must match.
func LoadDB(path string) (*AdvisoryDB, error) {
	return LoadDBWithTrust(path, nil)
}

// LoadDBWithTrust loads a local AdvisoryDB and, when trustedPubKey is provided
// and a `.manifest.json` exists alongside the DB, cryptographically verifies
// publisher authenticity via Ed25519 (setting TrustModel = "signed_manifest").
// Never trusts a public key embedded inside an untrusted database directory.
func LoadDBWithTrust(path string, trustedPubKey ed25519.PublicKey) (*AdvisoryDB, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultDBPath()
	}
	path = filepath.Clean(path)
	f, err := os.Open(path) // #nosec G304 -- user-configured or standard local cache path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxDBBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxDBBytes {
		return nil, fmt.Errorf("vulnerability database exceeds %d-byte limit", maxDBBytes)
	}

	// Verify integrity sidecar when present; fail closed on non-ENOENT read errors.
	// Never trust db.TrustModel from unmarshaled JSON — derive it strictly from
	// actual verification performed in this function.
	verifiedTrustModel := "unverified_local"
	if sumRaw, serr := os.ReadFile(path + ".sha256"); serr == nil { // #nosec G304 -- companion digest path
		want := strings.Fields(string(sumRaw))
		if len(want) == 0 {
			return nil, fmt.Errorf("invalid empty vulnerability database checksum sidecar")
		}
		sum := sha256.Sum256(raw)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(want[0], got) {
			return nil, fmt.Errorf("vulnerability database checksum mismatch: expected %s, got %s", want[0], got)
		}
		verifiedTrustModel = "local_integrity"
	} else if !errors.Is(serr, os.ErrNotExist) {
		return nil, fmt.Errorf("read vulnerability database checksum sidecar: %w", serr)
	}

	var db AdvisoryDB
	if err := json.Unmarshal(raw, &db); err != nil {
		return nil, fmt.Errorf("decode vulnerability database: %w", err)
	}
	if db.SchemaVersion != DBSchemaVersion {
		return nil, fmt.Errorf("unsupported vulnerability database schema %q", db.SchemaVersion)
	}
	db.TrustModel = verifiedTrustModel

	if len(trustedPubKey) > 0 {
		mRaw, merr := os.ReadFile(path + ".manifest.json") // #nosec G304 -- companion signed manifest
		if merr != nil {
			return nil, fmt.Errorf("trusted publisher key configured but signed manifest missing: %w", merr)
		}
		var m SignedAdvisoryManifest
		if err := json.Unmarshal(mRaw, &m); err != nil {
			return nil, fmt.Errorf("decode signed advisory manifest: %w", err)
		}
		if err := VerifySignedAdvisoryManifest(raw, m, trustedPubKey); err != nil {
			return nil, err
		}
		db.TrustModel = "signed_manifest"
	}
	return &db, nil
}

// SaveDBAtomic writes the advisory database and its SHA-256 sidecar atomically
// with rollback protection against downgrading to an older UpdatedAt timestamp.
func SaveDBAtomic(path string, db *AdvisoryDB) error {
	return saveDBAtomic(path, db, false)
}

func saveDBAtomic(path string, db *AdvisoryDB, allowRollback bool) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultDBPath()
	}
	path = filepath.Clean(path)
	if db.SchemaVersion == "" {
		db.SchemaVersion = DBSchemaVersion
	}
	if db.TrustModel == "" {
		db.TrustModel = "local_integrity"
	}
	// Rollback protection: refuse to overwrite a newer valid DB with an older timestamp unless explicitly forced.
	if !allowRollback && !db.UpdatedAt.IsZero() {
		if prev, err := LoadDB(path); err == nil && prev != nil && prev.UpdatedAt.After(db.UpdatedAt) {
			return fmt.Errorf("refusing vulnerability database rollback: existing DB updated %s is newer than candidate %s", prev.UpdatedAt.UTC().Format(time.RFC3339), db.UpdatedAt.UTC().Format(time.RFC3339))
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(db)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	tmp, err := os.CreateTemp(filepath.Dir(path), ".vulndb-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	sumTmp, err := os.CreateTemp(filepath.Dir(path), ".vulndb-sum-*.tmp")
	if err != nil {
		return err
	}
	sumTmpPath := sumTmp.Name()
	defer func() {
		if cleanup {
			_ = os.Remove(sumTmpPath)
		}
	}()
	if err := sumTmp.Chmod(0o600); err != nil {
		_ = sumTmp.Close()
		return err
	}
	if _, err := sumTmp.WriteString(digest + "  " + filepath.Base(path) + "\n"); err != nil {
		_ = sumTmp.Close()
		return err
	}
	if err := sumTmp.Sync(); err != nil {
		_ = sumTmp.Close()
		return err
	}
	if err := sumTmp.Close(); err != nil {
		return err
	}

	// Preserve last-known-good copy atomically before replacing the active database file.
	if st, serr := os.Lstat(path); serr == nil && st.Mode().IsRegular() && st.Size() > 0 && st.Size() <= maxDBBytes {
		if prevBytes, perr := os.ReadFile(path); perr == nil && len(prevBytes) > 0 { // #nosec G304 -- local cache path verified regular file
			if lkgTmp, lerr := os.CreateTemp(filepath.Dir(path), ".vulndb-lkg-*.tmp"); lerr == nil {
				lkgTmpPath := lkgTmp.Name()
				lkgOK := false
				if cerr := lkgTmp.Chmod(0o600); cerr == nil {
					if _, werr := lkgTmp.Write(prevBytes); werr == nil {
						if syerr := lkgTmp.Sync(); syerr == nil {
							if clerr := lkgTmp.Close(); clerr == nil {
								if rerr := os.Rename(lkgTmpPath, path+".lkg"); rerr == nil {
									lkgOK = true
								}
							}
						}
					}
				}
				if !lkgOK {
					_ = lkgTmp.Close()
					_ = os.Remove(lkgTmpPath)
				}
			}
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if err := os.Rename(sumTmpPath, path+".sha256"); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// EvaluateStatus checks availability, freshness, future-timestamp skew,
// provenance/trust model, parse completeness, and distribution coverage of
// an already-loaded (or nil) AdvisoryDB.
func EvaluateStatus(db *AdvisoryDB, loadErr error, distro, release string, now time.Time, maxAge time.Duration) domain.VulnDBStatus {
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	if db == nil {
		reason := "local vulnerability database not found; run 'lasa db update' to populate offline advisory intelligence"
		if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
			reason = fmt.Sprintf("local vulnerability database could not be loaded: %v", loadErr)
		}
		return domain.VulnDBStatus{
			Available: false,
			Reason:    reason,
		}
	}
	age := now.UTC().Sub(db.UpdatedAt)
	futureTS := !db.UpdatedAt.IsZero() && age < -MaxClockSkew
	ageHours := int(age.Hours())
	if ageHours < 0 {
		ageHours = 0
	}
	stale := db.UpdatedAt.IsZero() || age > maxAge || futureTS
	partial := len(db.FeedErrors) > 0 || db.InvalidRecords > 0
	covered := distroCovered(db, distro, release)
	trustModel := db.TrustModel
	if trustModel == "" {
		trustModel = "local_integrity"
	}
	reason := "offline vulnerability database loaded"
	switch {
	case futureTS:
		reason = fmt.Sprintf("vulnerability database updated_at (%s) is in the future beyond %s clock-skew tolerance", db.UpdatedAt.UTC().Format(time.RFC3339), MaxClockSkew)
	case stale:
		reason = fmt.Sprintf("vulnerability database is stale (%d hours old; threshold %d hours); run 'lasa db update'", ageHours, int(maxAge.Hours()))
	case len(db.FeedErrors) > 0:
		reason = fmt.Sprintf("vulnerability database update had %d feed error(s): %s", len(db.FeedErrors), strings.Join(db.FeedErrors, "; "))
	case db.InvalidRecords > 0:
		reason = fmt.Sprintf("vulnerability database contains %d invalid/unparsed advisory record(s); coverage may be partial", db.InvalidRecords)
	case distro != "" && !covered:
		reason = fmt.Sprintf("vulnerability database does not include advisories for distribution %q %q", distro, release)
	}
	return domain.VulnDBStatus{
		Available:         true,
		Stale:             stale,
		FutureTimestamp:   futureTS,
		Partial:           partial,
		Source:            db.Source,
		TrustModel:        trustModel,
		UpdatedAt:         db.UpdatedAt,
		AgeHours:          ageHours,
		AdvisoryCount:     len(db.Advisories),
		InvalidRecords:    db.InvalidRecords,
		UnsupportedRanges: db.UnsupportedRanges,
		WithdrawnCount:    db.WithdrawnCount,
		FeedErrors:        db.FeedErrors,
		DistroCovered:     covered,
		Reason:            reason,
	}
}

// Match matches installed packages against the local offline AdvisoryDB using
// native distribution version comparators. It never returns zero-vulnerability
// confidence when the database is absent or uncovered.
func Match(packages []domain.Package, distro, release string, db *AdvisoryDB, loadErr error, now time.Time, maxAge time.Duration) ([]domain.Vulnerability, domain.VulnDBStatus) {
	status := EvaluateStatus(db, loadErr, distro, release, now, maxAge)
	if !status.Available || len(packages) == 0 || len(db.Advisories) == 0 {
		return nil, status
	}

	normDistro := normalizeDistro(distro)
	normRel := normalizeRelease(normDistro, release)

	// Index advisories by lowercase package name for O(packages + advisories) matching.
	byPkg := make(map[string][]Advisory, len(db.Advisories))
	for _, adv := range db.Advisories {
		if adv.Withdrawn {
			continue
		}
		if !advisoryMatchesDistro(adv, normDistro, normRel) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(adv.Package))
		if key != "" {
			byPkg[key] = append(byPkg[key], adv)
		}
	}

	seen := map[string]struct{}{}
	var matches []domain.Vulnerability

	for _, pkg := range packages {
		// Never match secondary non-OS ecosystems (pip, npm, snap, flatpak) against
		// native Linux OS distribution advisories!
		switch strings.ToLower(strings.TrimSpace(pkg.Manager)) {
		case "pip", "npm", "snap", "flatpak", "cargo", "gomod", "dotnet", "jar":
			continue
		}
		if pkg.Version == "" || strings.EqualFold(pkg.Version, "unknown") {
			continue
		}
		// Check both binary package name and source package name (Debian/Ubuntu/RPM advisories
		// frequently index by source package while dpkg/rpm report binary packages).
		candidates := []struct {
			name string
			ver  string
		}{{strings.ToLower(pkg.Name), pkg.Version}}
		if pkg.Source != "" && !strings.EqualFold(pkg.Source, pkg.Name) {
			sv := pkg.SourceVersion
			if sv == "" {
				sv = pkg.Version
			}
			candidates = append(candidates, struct {
				name string
				ver  string
			}{strings.ToLower(pkg.Source), sv})
		}

		for _, cand := range candidates {
			advs := byPkg[cand.name]
			for _, adv := range advs {
				if adv.Arch != "" && pkg.Arch != "" && !archMatches(adv.Arch, pkg.Arch) {
					continue
				}
				fixed, affected := isVersionAffected(adv, cand.ver, normDistro)
				if !affected {
					continue
				}
				vulnID := primaryVulnID(adv)
				dedupKey := vulnID + "|" + pkg.Name + "|" + pkg.Version
				if _, exists := seen[dedupKey]; exists {
					continue
				}
				seen[dedupKey] = struct{}{}
				rem := packageRemediation(pkg.Manager, pkg.Name, fixed)
				matches = append(matches, domain.Vulnerability{
					ID:               vulnID,
					Package:          pkg.Name,
					InstalledVersion: pkg.Version,
					FixedVersion:     fixed,
					Distro:           distro,
					Ecosystem:        adv.Ecosystem,
					Severity:         normalizeSeverity(adv.Severity),
					SeveritySource:   adv.SeveritySource,
					AdvisorySource:   adv.AdvisorySource,
					Summary:          adv.Summary,
					References:       adv.References,
					Remediation:      rem,
				})
			}
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if sevRank(matches[i].Severity) != sevRank(matches[j].Severity) {
			return sevRank(matches[i].Severity) < sevRank(matches[j].Severity)
		}
		if matches[i].Package != matches[j].Package {
			return matches[i].Package < matches[j].Package
		}
		return matches[i].ID < matches[j].ID
	})
	return matches, status
}

func isVersionAffected(adv Advisory, installedVer, distro string) (string, bool) {
	// 1. Check explicit OSV affected-versions list first.
	for _, v := range adv.Versions {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if installedVer == v || Compare(distro, installedVer, v) == 0 {
			return adv.FixedVersion, true
		}
	}

	if len(adv.Ranges) == 0 {
		if len(adv.Versions) > 0 {
			return "", false
		}
		if adv.FixedVersion != "" {
			if Compare(distro, installedVer, adv.FixedVersion) < 0 {
				return adv.FixedVersion, true
			}
		}
		return "", false
	}

	for _, r := range adv.Ranges {
		cmpEco := distro
		switch strings.ToUpper(strings.TrimSpace(r.Type)) {
		case "", "ECOSYSTEM":
			cmpEco = distro
		case "SEMVER":
			cmpEco = "semver"
		default:
			// Never evaluate GIT commit SHAs or unsupported range types with package comparators!
			continue
		}
		if r.Introduced != "" && r.Introduced != "0" {
			if Compare(cmpEco, installedVer, r.Introduced) < 0 {
				continue
			}
		}
		// Exclusive upper bounds: fixed and limit
		if r.Fixed != "" {
			if Compare(cmpEco, installedVer, r.Fixed) < 0 {
				return r.Fixed, true
			}
			continue
		}
		if r.Limit != "" {
			if Compare(cmpEco, installedVer, r.Limit) < 0 {
				return adv.FixedVersion, true
			}
			continue
		}
		// Inclusive upper bound: last_affected
		if r.LastAffected != "" {
			if Compare(cmpEco, installedVer, r.LastAffected) <= 0 {
				return adv.FixedVersion, true
			}
			continue
		}
		// Open-ended introduced with no fix/last_affected/limit
		return adv.FixedVersion, true
	}
	return "", false
}

func distroCovered(db *AdvisoryDB, distro, release string) bool {
	if distro == "" {
		return len(db.Ecosystems) > 0
	}
	nd := normalizeDistro(distro)
	nr := normalizeRelease(nd, release)
	for _, eco := range db.Ecosystems {
		d, r := parseEcosystem(eco)
		if d == nd && (r == "" || nr == "" || r == nr) {
			return true
		}
	}
	for _, adv := range db.Advisories {
		if advisoryMatchesDistro(adv, nd, nr) {
			return true
		}
	}
	return false
}

func advisoryMatchesDistro(adv Advisory, distro, release string) bool {
	ad := normalizeDistro(adv.Distro)
	advRel := adv.Release
	if ad == "" || advRel == "" {
		ecoDistro, ecoRel := parseEcosystem(adv.Ecosystem)
		if ad == "" {
			ad = ecoDistro
		}
		if advRel == "" {
			advRel = ecoRel
		}
	}
	if ad != distro {
		return false
	}
	if advRel == "" || release == "" {
		return true
	}
	return normalizeRelease(ad, advRel) == release
}

func normalizeDistro(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	switch {
	case d == "ubuntu" || d == "linuxmint" || d == "pop":
		return "ubuntu"
	case d == "debian" || d == "kali":
		return "debian"
	case d == "alpine":
		return "alpine"
	case d == "rhel" || d == "redhat" || d == "red hat" || d == "centos":
		return "rhel"
	case d == "rocky" || d == "rocky linux":
		return "rocky"
	case d == "almalinux" || d == "alma":
		return "almalinux"
	case d == "fedora":
		return "fedora"
	case strings.Contains(d, "opensuse"):
		return "opensuse"
	case strings.Contains(d, "sles") || strings.Contains(d, "suse"):
		return "suse"
	case d == "arch" || d == "arch linux" || d == "manjaro":
		return "arch"
	case d == "amzn" || strings.Contains(d, "amazon"):
		return "amazon"
	default:
		return d
	}
}

// ParseTrustedEd25519KeyHex decodes a 64-character hex Ed25519 public key.
func ParseTrustedEd25519KeyHex(raw string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid hex Ed25519 public key: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d (expected %d bytes)", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

func archMatches(a, b string) bool {
	norm := func(s string) string {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "x86_64", "amd64":
			return "amd64"
		case "aarch64", "arm64":
			return "arm64"
		case "all", "noarch", "any":
			return "any"
		default:
			return strings.ToLower(strings.TrimSpace(s))
		}
	}
	na, nb := norm(a), norm(b)
	return na == "any" || nb == "any" || na == nb
}

func normalizeRelease(distro, rel string) string {
	rel = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(rel), "v"))
	if rel == "" {
		return ""
	}
	switch distro {
	case "alpine":
		// "3.20.3" -> "3.20"
		parts := strings.Split(rel, ".")
		if len(parts) >= 2 {
			return parts[0] + "." + parts[1]
		}
	case "rhel", "rocky", "almalinux", "debian":
		// "9.4" -> "9", "12.5" -> "12"
		if idx := strings.IndexByte(rel, '.'); idx > 0 {
			return rel[:idx]
		}
	}
	return rel
}

func parseEcosystem(eco string) (string, string) {
	base, rel, _ := strings.Cut(eco, ":")
	d := normalizeDistro(base)
	return d, normalizeRelease(d, rel)
}

func primaryVulnID(adv Advisory) string {
	if strings.HasPrefix(strings.ToUpper(adv.ID), "CVE-") {
		return strings.ToUpper(adv.ID)
	}
	for _, a := range adv.Aliases {
		if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
			return strings.ToUpper(a)
		}
	}
	return adv.ID
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	default:
		return "unknown"
	}
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func packageRemediation(manager, pkg, fixed string) string {
	verNote := ""
	if fixed != "" {
		verNote = fmt.Sprintf(" (fixed in %s)", fixed)
	}
	switch manager {
	case "apt":
		return fmt.Sprintf("Update %s via APT%s: sudo apt-get update && sudo apt-get install --only-upgrade %s", pkg, verNote, pkg)
	case "dnf":
		return fmt.Sprintf("Update %s via DNF%s: sudo dnf upgrade %s", pkg, verNote, pkg)
	case "zypper":
		return fmt.Sprintf("Update %s via Zypper%s: sudo zypper update %s", pkg, verNote, pkg)
	case "apk":
		return fmt.Sprintf("Update %s via APK%s: sudo apk upgrade %s", pkg, verNote, pkg)
	case "pacman":
		return fmt.Sprintf("Perform a full Arch system update%s: sudo pacman -Syu", verNote)
	default:
		return fmt.Sprintf("Upgrade package %s to a patched distribution release%s.", pkg, verNote)
	}
}
