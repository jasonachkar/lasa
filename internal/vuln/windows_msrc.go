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
	// WindowsMSRCSchemaVersion identifies LASA's normalized Windows MSRC advisory DB schema.
	WindowsMSRCSchemaVersion = "lasa.windows-msrc/v1"
	// MaxMSRCAdvisoryBytes bounds untrusted MSRC/CSAF JSON ingestion to 16 MiB.
	MaxMSRCAdvisoryBytes = 16 << 20
	// MaxMSRCAdvisoryEntries bounds parsed advisory count to prevent memory exhaustion.
	MaxMSRCAdvisoryEntries = 50000
	// MaxKBSupersedenceDepth bounds KB supersedence graph traversal depth.
	MaxKBSupersedenceDepth = 64
	// WindowsRuntimePendingReboot marks a KB-resolved vulnerability whose reboot has not occurred.
	WindowsRuntimePendingReboot = "pending_reboot_not_yet_active"
)

// WindowsBuild represents a parsed Windows OS version/build/UBR tuple
// (e.g. 10.0.22631.4602 or 10.0.20348.2849) with exact numeric fields.
type WindowsBuild struct {
	Major   int    `json:"major"`
	Minor   int    `json:"minor"`
	Build   int    `json:"build"`
	UBR     int    `json:"ubr"`
	HasUBR  bool   `json:"has_ubr"`
	Edition string `json:"edition,omitempty"`
	Arch    string `json:"arch,omitempty"`
	Channel string `json:"channel,omitempty"`
	Raw     string `json:"raw,omitempty"`
}

// ParseWindowsBuild parses a Windows version string of the form
// Major.Minor.Build[.UBR] using strict non-negative integer parsing.
func ParseWindowsBuild(raw string) (WindowsBuild, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "v"), "V")
	if trimmed == "" {
		return WindowsBuild{}, fmt.Errorf("empty windows build string")
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return WindowsBuild{}, fmt.Errorf("invalid windows build %q: expected 3 or 4 numeric components", raw)
	}
	vals := make([]int, len(parts))
	for i, p := range parts {
		if p == "" {
			return WindowsBuild{}, fmt.Errorf("invalid windows build %q: empty component", raw)
		}
		for j := 0; j < len(p); j++ {
			if !isDigit(p[j]) {
				return WindowsBuild{}, fmt.Errorf("invalid windows build %q: non-numeric component %q", raw, p)
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return WindowsBuild{}, fmt.Errorf("invalid windows build %q: component %q out of range", raw, p)
		}
		vals[i] = n
	}
	wb := WindowsBuild{
		Major:  vals[0],
		Minor:  vals[1],
		Build:  vals[2],
		HasUBR: len(vals) == 4,
		Raw:    raw,
	}
	if wb.HasUBR {
		wb.UBR = vals[3]
	}
	return wb, nil
}

// String formats a WindowsBuild into its canonical dotted numeric form.
func (b WindowsBuild) String() string {
	if b.HasUBR {
		return fmt.Sprintf("%d.%d.%d.%d", b.Major, b.Minor, b.Build, b.UBR)
	}
	return fmt.Sprintf("%d.%d.%d", b.Major, b.Minor, b.Build)
}

// SameBranch reports whether two Windows builds belong to the same servicing
// branch (identical Major, Minor, and Build number).
func (b WindowsBuild) SameBranch(other WindowsBuild) bool {
	return b.Major == other.Major && b.Minor == other.Minor && b.Build == other.Build
}

// CompareWindowsBuild compares two WindowsBuild values numerically
// (Major, Minor, Build, UBR). Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareWindowsBuild(a, b WindowsBuild) int {
	for _, pair := range [][2]int{
		{a.Major, b.Major},
		{a.Minor, b.Minor},
		{a.Build, b.Build},
		{a.UBR, b.UBR},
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

// CompareWindowsVersion performs exact numeric comparison for Windows product
// and runtime version strings (Office Click-to-Run, .NET, Edge, OpenSSH-Win).
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareWindowsVersion(a, b string) int {
	a = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(a), "v"), "V")
	b = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(b), "v"), "V")
	if a == b {
		return 0
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		sa, sb := "0", "0"
		if i < len(pa) && pa[i] != "" {
			sa = pa[i]
		}
		if i < len(pb) && pb[i] != "" {
			sb = pb[i]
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

func compareVersionTail(a, b string) int {
	a = strings.ToLower(a)
	b = strings.ToLower(b)
	if a == b {
		return 0
	}
	// Pre-release suffixes (e.g. -preview, -rc, -beta) sort before release ("").
	aPre := strings.HasPrefix(a, "-")
	bPre := strings.HasPrefix(b, "-")
	if aPre != bPre {
		if aPre {
			return -1
		}
		return 1
	}
	// Patch suffixes (e.g. p1 vs p10) sort after bare release ("").
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}
	// Compare prefix letters then numeric suffix numerically.
	ia, ib := 0, 0
	for ia < len(a) && !isDigit(a[ia]) {
		ia++
	}
	for ib < len(b) && !isDigit(b[ib]) {
		ib++
	}
	if a[:ia] != b[:ib] {
		if a[:ia] < b[:ib] {
			return -1
		}
		return 1
	}
	return compareNumericStrings(a[ia:], b[ib:])
}

// NormalizeKB normalizes a Microsoft Knowledge Base identifier (e.g. "kb5044285"
// or "5044285") into canonical uppercase form "KB5044285". Returns "" if invalid.
func NormalizeKB(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "KB")
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return ""
		}
	}
	return "KB" + s
}

// WindowsKBGraph models Microsoft cumulative update KB supersedence chains
// (edge A -> B means KB A supersedes KB B) with cycle-safe traversal.
type WindowsKBGraph struct {
	supersedes map[string][]string
}

// NewWindowsKBGraph constructs a normalized, deduplicated KB supersedence graph.
func NewWindowsKBGraph(supersedes map[string][]string) *WindowsKBGraph {
	g := &WindowsKBGraph{
		supersedes: make(map[string][]string, len(supersedes)),
	}
	for kb, targets := range supersedes {
		normKB := NormalizeKB(kb)
		if normKB == "" {
			continue
		}
		seen := make(map[string]struct{}, len(targets))
		for _, t := range targets {
			normT := NormalizeKB(t)
			if normT == "" || normT == normKB {
				continue
			}
			if _, ok := seen[normT]; ok {
				continue
			}
			seen[normT] = struct{}{}
			g.supersedes[normKB] = append(g.supersedes[normKB], normT)
		}
		sort.Strings(g.supersedes[normKB])
	}
	return g
}

// Resolves reports whether any KB in installedKBs equals targetKB or transitively
// supersedes targetKB. Traversal is cycle-safe and bounded by MaxKBSupersedenceDepth.
// Returns (resolved, resolvingInstalledKB, chain).
func (g *WindowsKBGraph) Resolves(installedKBs []string, targetKB string) (bool, string, []string) {
	normTarget := NormalizeKB(targetKB)
	if normTarget == "" || len(installedKBs) == 0 {
		return false, "", nil
	}
	normInstalled := make([]string, 0, len(installedKBs))
	seenInstalled := make(map[string]struct{}, len(installedKBs))
	for _, raw := range installedKBs {
		kb := NormalizeKB(raw)
		if kb == "" {
			continue
		}
		if _, dup := seenInstalled[kb]; dup {
			continue
		}
		seenInstalled[kb] = struct{}{}
		normInstalled = append(normInstalled, kb)
	}
	sort.Strings(normInstalled)

	// Fast path: direct KB installation match.
	for _, kb := range normInstalled {
		if kb == normTarget {
			return true, kb, []string{kb}
		}
	}
	if g == nil || len(g.supersedes) == 0 {
		return false, "", nil
	}

	// Cycle-safe BFS from each installed KB to find shortest supersedence chain.
	for _, start := range normInstalled {
		type node struct {
			kb    string
			depth int
		}
		visited := map[string]bool{start: true}
		parent := map[string]string{}
		queue := []node{{kb: start, depth: 0}}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.depth >= MaxKBSupersedenceDepth {
				continue
			}
			for _, next := range g.supersedes[cur.kb] {
				if visited[next] {
					continue
				}
				visited[next] = true
				parent[next] = cur.kb
				if next == normTarget {
					chain := []string{next}
					for p := cur.kb; ; p = parent[p] {
						chain = append(chain, p)
						if p == start {
							break
						}
					}
					for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
						chain[i], chain[j] = chain[j], chain[i]
					}
					return true, start, chain
				}
				queue = append(queue, node{kb: next, depth: cur.depth + 1})
			}
		}
	}
	return false, "", nil
}

// WindowsAdvisory represents a normalized MSRC / CSAF Windows security advisory.
type WindowsAdvisory struct {
	ID                string              `json:"id"`
	CVE               string              `json:"cve,omitempty"`
	Title             string              `json:"title,omitempty"`
	Product           string              `json:"product,omitempty"` // windows, office, dotnet, edge, openssh-win
	ProductName       string              `json:"product_name,omitempty"`
	Channel           string              `json:"channel,omitempty"` // e.g. Current, Monthly Enterprise, Semi-Annual Enterprise
	Edition           string              `json:"edition,omitempty"` // optional edition restriction
	Arch              string              `json:"arch,omitempty"`    // optional arch restriction (amd64, arm64, x86)
	TargetMajor       int                 `json:"target_major,omitempty"`
	TargetMinor       int                 `json:"target_minor,omitempty"`
	TargetBuild       int                 `json:"target_build,omitempty"`
	FixedBuild        string              `json:"fixed_build,omitempty"` // e.g. 10.0.22631.4602
	FixedUBR          int                 `json:"fixed_ubr,omitempty"`
	IntroducedVersion string              `json:"introduced_version,omitempty"`
	FixedVersion      string              `json:"fixed_version,omitempty"` // Office / .NET / Edge / OpenSSH-Win
	FixedKBs          []string            `json:"fixed_kbs,omitempty"`
	Supersedes        map[string][]string `json:"supersedes,omitempty"`
	Severity          string              `json:"severity"`
	CVSSScore         float64             `json:"cvss_score,omitempty"`
	Exploited         bool                `json:"exploited,omitempty"`
	KEV               bool                `json:"kev,omitempty"`
	Withdrawn         bool                `json:"withdrawn,omitempty"`
	Summary           string              `json:"summary,omitempty"`
	References        []string            `json:"references,omitempty"`
	AdvisorySource    string              `json:"advisory_source,omitempty"`
}

// WindowsAdvisoryDB holds offline Windows MSRC/CSAF advisories and the KB supersedence graph.
type WindowsAdvisoryDB struct {
	SchemaVersion  string              `json:"schema_version"`
	Source         string              `json:"source"`
	TrustModel     string              `json:"trust_model,omitempty"`
	UpdatedAt      time.Time           `json:"updated_at"`
	Advisories     []WindowsAdvisory   `json:"advisories"`
	KBSupersedence map[string][]string `json:"kb_supersedence,omitempty"`
	InvalidRecords int                 `json:"invalid_records,omitempty"`
}

// ParseMSRCAdvisories parses bounded (<= 16 MiB) MSRC / CSAF-style JSON payloads
// into a normalized WindowsAdvisoryDB.
func ParseMSRCAdvisories(raw []byte) (WindowsAdvisoryDB, error) {
	if len(raw) == 0 {
		return WindowsAdvisoryDB{}, fmt.Errorf("empty MSRC advisory payload")
	}
	if len(raw) > MaxMSRCAdvisoryBytes {
		return WindowsAdvisoryDB{}, fmt.Errorf("MSRC advisory payload exceeds %d-byte limit", MaxMSRCAdvisoryBytes)
	}

	var envelope struct {
		SchemaVersion  string              `json:"schema_version"`
		Source         string              `json:"source"`
		TrustModel     string              `json:"trust_model"`
		UpdatedAt      time.Time           `json:"updated_at"`
		Advisories     []WindowsAdvisory   `json:"advisories"`
		KBSupersedence map[string][]string `json:"kb_supersedence"`
		Document       *msrcCSAFDocument   `json:"document"`
		ProductTree    *msrcCSAFProdTree   `json:"product_tree"`
		Vulns          []msrcCSAFVuln      `json:"vulnerabilities"`
		CVRFTracking   *msrcCVRFTracking   `json:"DocumentTracking"`
		CVRFProdTree   *msrcCVRFProdTree   `json:"ProductTree"`
		CVRFVulns      []msrcCVRFVuln      `json:"Vulnerability"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return WindowsAdvisoryDB{}, fmt.Errorf("decode MSRC advisories: %w", err)
	}

	db := WindowsAdvisoryDB{
		SchemaVersion:  envelope.SchemaVersion,
		Source:         envelope.Source,
		TrustModel:     envelope.TrustModel,
		UpdatedAt:      envelope.UpdatedAt,
		KBSupersedence: map[string][]string{},
	}
	if db.SchemaVersion == "" {
		db.SchemaVersion = WindowsMSRCSchemaVersion
	}
	if db.Source == "" {
		db.Source = "msrc-csaf"
	}
	for kb, targets := range envelope.KBSupersedence {
		mergeKBSupersedence(db.KBSupersedence, kb, targets)
	}

	switch {
	case len(envelope.Advisories) > 0:
		if len(envelope.Advisories) > MaxMSRCAdvisoryEntries {
			return WindowsAdvisoryDB{}, fmt.Errorf("MSRC advisory count %d exceeds %d entry cap", len(envelope.Advisories), MaxMSRCAdvisoryEntries)
		}
		for _, adv := range envelope.Advisories {
			norm, ok := normalizeWindowsAdvisory(adv, db.Source, db.KBSupersedence)
			if !ok {
				db.InvalidRecords++
				continue
			}
			db.Advisories = append(db.Advisories, norm)
		}
	case envelope.Document != nil || len(envelope.Vulns) > 0:
		if envelope.Document == nil || strings.TrimSpace(envelope.Document.Tracking.ID) == "" {
			return WindowsAdvisoryDB{}, fmt.Errorf("CSAF MSRC document missing document.tracking.id")
		}
		if db.UpdatedAt.IsZero() {
			if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(envelope.Document.Tracking.CurrentReleaseDate)); err == nil {
				db.UpdatedAt = ts.UTC()
			}
		}
		if len(envelope.Vulns) > MaxMSRCAdvisoryEntries {
			return WindowsAdvisoryDB{}, fmt.Errorf("MSRC CSAF vulnerability count %d exceeds %d entry cap", len(envelope.Vulns), MaxMSRCAdvisoryEntries)
		}
		if err := parseMSRCCSAF(&db, envelope.Document, envelope.ProductTree, envelope.Vulns); err != nil {
			return WindowsAdvisoryDB{}, err
		}
	case envelope.CVRFTracking != nil || len(envelope.CVRFVulns) > 0:
		if err := parseMSRCCVRF(&db, envelope.CVRFTracking, envelope.CVRFProdTree, envelope.CVRFVulns); err != nil {
			return WindowsAdvisoryDB{}, err
		}
	default:
		return WindowsAdvisoryDB{}, fmt.Errorf("MSRC advisory payload contains neither advisories, CSAF vulnerabilities, nor CVRF vulnerabilities")
	}

	return db, nil
}

type msrcCSAFDocument struct {
	Title    string `json:"title"`
	Tracking struct {
		ID                 string `json:"id"`
		CurrentReleaseDate string `json:"current_release_date"`
	} `json:"tracking"`
	AggregateSeverity struct {
		Text string `json:"text"`
	} `json:"aggregate_severity"`
}

type msrcCSAFBranch struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Product  *struct {
		Name      string `json:"name"`
		ProductID string `json:"product_id"`
	} `json:"product"`
	Branches []msrcCSAFBranch `json:"branches"`
}

type msrcCSAFProdTree struct {
	Branches        []msrcCSAFBranch `json:"branches"`
	FullProductName []struct {
		Name      string `json:"name"`
		ProductID string `json:"product_id"`
	} `json:"full_product_names"`
}

type msrcCSAFVuln struct {
	CVE          string `json:"cve"`
	Title        string `json:"title"`
	Remediations []struct {
		Category     string   `json:"category"`
		Details      string   `json:"details"`
		URL          string   `json:"url"`
		FixedBuild   string   `json:"fixed_build"`
		FixedVersion string   `json:"fixed_version"`
		Channel      string   `json:"channel"`
		ProductIDs   []string `json:"product_ids"`
		Supersedes   []string `json:"supersedes"`
	} `json:"remediations"`
	Threats []struct {
		Category    string   `json:"category"`
		Details     string   `json:"details"`
		ProductIDs  []string `json:"product_ids"`
		Description string   `json:"description"`
	} `json:"threats"`
	Scores []struct {
		CVSSV3 *struct {
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvss_v3"`
	} `json:"scores"`
}

func parseMSRCCSAF(db *WindowsAdvisoryDB, doc *msrcCSAFDocument, tree *msrcCSAFProdTree, vulns []msrcCSAFVuln) error {
	prodNames := map[string]string{}
	if tree != nil {
		var walk func(brs []msrcCSAFBranch)
		walk = func(brs []msrcCSAFBranch) {
			for _, b := range brs {
				if b.Product != nil && b.Product.ProductID != "" {
					prodNames[b.Product.ProductID] = b.Product.Name
				}
				if len(b.Branches) > 0 {
					walk(b.Branches)
				}
			}
		}
		walk(tree.Branches)
		for _, fp := range tree.FullProductName {
			if fp.ProductID != "" {
				prodNames[fp.ProductID] = fp.Name
			}
		}
	}

	defaultSev := normalizeVendorSeverity(doc.AggregateSeverity.Text)
	for _, v := range vulns {
		cve := strings.ToUpper(strings.TrimSpace(v.CVE))
		if cve == "" {
			db.InvalidRecords++
			continue
		}
		sev := defaultSev
		var cvss float64
		for _, sc := range v.Scores {
			if sc.CVSSV3 != nil {
				if sc.CVSSV3.BaseScore > cvss {
					cvss = sc.CVSSV3.BaseScore
				}
				if s := normalizeVendorSeverity(sc.CVSSV3.BaseSeverity); s != "unknown" {
					sev = s
				}
			}
		}
		exploited := false
		for _, th := range v.Threats {
			lowCat := strings.ToLower(strings.TrimSpace(th.Category))
			lowDet := strings.ToLower(strings.TrimSpace(th.Details + " " + th.Description))
			if lowCat == "exploit_status" && strings.Contains(lowDet, "exploited:yes") {
				exploited = true
			}
			if lowCat == "impact" && sev == "unknown" {
				if s := normalizeVendorSeverity(lowDet); s != "unknown" {
					sev = s
				}
			}
		}
		for _, rem := range v.Remediations {
			if rem.Category != "" && !strings.EqualFold(rem.Category, "vendor_fix") {
				continue
			}
			kb := extractKBFromText(rem.Details)
			if kb == "" {
				kb = extractKBFromText(rem.URL)
			}
			if kb != "" && len(rem.Supersedes) > 0 {
				mergeKBSupersedence(db.KBSupersedence, kb, rem.Supersedes)
			}
			pids := rem.ProductIDs
			if len(pids) == 0 {
				pids = []string{""}
			}
			for _, pid := range pids {
				if len(db.Advisories) >= MaxMSRCAdvisoryEntries {
					return fmt.Errorf("MSRC CSAF expanded advisory count exceeds %d entry cap", MaxMSRCAdvisoryEntries)
				}
				pName := prodNames[pid]
				product, arch, channel := inferWindowsProductMeta(pName, rem.Channel)
				var kbs []string
				if kb != "" {
					kbs = []string{kb}
				}
				var refs []string
				if rem.URL != "" {
					refs = []string{rem.URL}
				}
				adv := WindowsAdvisory{
					ID:             cve,
					CVE:            cve,
					Title:          v.Title,
					Product:        product,
					ProductName:    pName,
					Channel:        channel,
					Arch:           arch,
					FixedBuild:     rem.FixedBuild,
					FixedVersion:   rem.FixedVersion,
					FixedKBs:       kbs,
					Severity:       sev,
					CVSSScore:      cvss,
					Exploited:      exploited,
					Summary:        v.Title,
					References:     refs,
					AdvisorySource: db.Source,
				}
				norm, ok := normalizeWindowsAdvisory(adv, db.Source, db.KBSupersedence)
				if !ok {
					db.InvalidRecords++
					continue
				}
				db.Advisories = append(db.Advisories, norm)
			}
		}
	}
	return nil
}

func extractKBFromText(s string) string {
	upper := strings.ToUpper(s)
	for i := 0; i < len(upper); i++ {
		if i+2 < len(upper) && upper[i] == 'K' && upper[i+1] == 'B' && isDigit(upper[i+2]) {
			j := i + 2
			for j < len(upper) && isDigit(upper[j]) {
				j++
			}
			return upper[i:j]
		}
	}
	return ""
}

func inferWindowsProductMeta(productName, explicitChannel string) (product, arch, channel string) {
	low := strings.ToLower(productName)
	switch {
	case strings.Contains(low, "office") || strings.Contains(low, "microsoft 365"):
		product = "office"
	case strings.Contains(low, ".net") || strings.Contains(low, "dotnet"):
		product = "dotnet"
	case strings.Contains(low, "edge"):
		product = "edge"
	case strings.Contains(low, "openssh"):
		product = "openssh-win"
	default:
		product = "windows"
	}
	switch {
	case strings.Contains(low, "arm64"):
		arch = "arm64"
	case strings.Contains(low, "x64") || strings.Contains(low, "amd64") || strings.Contains(low, "64-bit"):
		arch = "amd64"
	case strings.Contains(low, "x86") || strings.Contains(low, "32-bit"):
		arch = "x86"
	}
	channel = strings.TrimSpace(explicitChannel)
	if channel == "" {
		switch {
		case strings.Contains(low, "semi-annual enterprise"):
			channel = "Semi-Annual Enterprise"
		case strings.Contains(low, "monthly enterprise"):
			channel = "Monthly Enterprise"
		case strings.Contains(low, "current channel"):
			channel = "Current"
		}
	}
	return product, arch, channel
}

func normalizeWindowsAdvisory(adv WindowsAdvisory, defaultSource string, kbGraph map[string][]string) (WindowsAdvisory, bool) {
	adv.CVE = strings.ToUpper(strings.TrimSpace(adv.CVE))
	adv.ID = strings.TrimSpace(adv.ID)
	if adv.ID == "" {
		adv.ID = adv.CVE
	}
	if adv.ID == "" {
		return WindowsAdvisory{}, false
	}
	if adv.CVE == "" && strings.HasPrefix(strings.ToUpper(adv.ID), "CVE-") {
		adv.CVE = strings.ToUpper(adv.ID)
	}
	adv.Product = normalizeWindowsProduct(adv.Product)
	adv.Arch = normalizeWindowsArch(adv.Arch)
	adv.Channel = strings.TrimSpace(adv.Channel)
	adv.Edition = strings.TrimSpace(adv.Edition)
	adv.Severity = normalizeVendorSeverity(adv.Severity)
	if adv.AdvisorySource == "" {
		adv.AdvisorySource = defaultSource
	}

	if adv.FixedBuild != "" {
		wb, err := ParseWindowsBuild(adv.FixedBuild)
		if err != nil {
			return WindowsAdvisory{}, false
		}
		adv.TargetMajor = wb.Major
		adv.TargetMinor = wb.Minor
		adv.TargetBuild = wb.Build
		if wb.HasUBR {
			adv.FixedUBR = wb.UBR
		}
		adv.FixedBuild = wb.String()
	}

	var kbs []string
	seenKB := map[string]struct{}{}
	for _, rawKB := range adv.FixedKBs {
		kb := NormalizeKB(rawKB)
		if kb == "" {
			continue
		}
		if _, dup := seenKB[kb]; dup {
			continue
		}
		seenKB[kb] = struct{}{}
		kbs = append(kbs, kb)
	}
	sort.Strings(kbs)
	adv.FixedKBs = kbs

	for kb, targets := range adv.Supersedes {
		mergeKBSupersedence(kbGraph, kb, targets)
	}
	return adv, true
}

func mergeKBSupersedence(dst map[string][]string, kb string, targets []string) {
	normKB := NormalizeKB(kb)
	if normKB == "" {
		return
	}
	existing := map[string]struct{}{}
	for _, e := range dst[normKB] {
		existing[e] = struct{}{}
	}
	for _, t := range targets {
		nt := NormalizeKB(t)
		if nt == "" || nt == normKB {
			continue
		}
		if _, ok := existing[nt]; !ok {
			existing[nt] = struct{}{}
			dst[normKB] = append(dst[normKB], nt)
		}
	}
	sort.Strings(dst[normKB])
}

func normalizeWindowsProduct(p string) string {
	low := strings.ToLower(strings.TrimSpace(p))
	switch low {
	case "", "windows", "windows-os", "microsoft windows":
		return "windows"
	case "office", "microsoft office", "microsoft 365", "microsoft 365 apps", "office-c2r":
		return "office"
	case ".net", "dotnet", "dotnet-runtime", "aspnetcore":
		return "dotnet"
	case "edge", "microsoft edge", "msedge":
		return "edge"
	case "openssh", "openssh-win", "openssh for windows":
		return "openssh-win"
	default:
		return low
	}
}

func normalizeWindowsArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "", "all", "any", "noarch", "universal":
		return ""
	case "amd64", "x64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	case "x86", "386", "i386", "i686":
		return "x86"
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

// WindowsProductInventory describes an installed Windows software/runtime product
// such as Office Click-to-Run, .NET, Microsoft Edge, or OpenSSH for Windows.
type WindowsProductInventory struct {
	Product string `json:"product"` // office, dotnet, edge, openssh-win
	Name    string `json:"name,omitempty"`
	Version string `json:"version"`
	Channel string `json:"channel,omitempty"` // e.g. Current, Monthly Enterprise, Semi-Annual Enterprise
	Arch    string `json:"arch,omitempty"`
}

// WindowsHostInventory captures the read-only host OS build, installed KBs,
// pending reboot state, and product/runtime inventory used for offline matching.
type WindowsHostInventory struct {
	OSVersion        string                    `json:"os_version"` // e.g. 10.0.22631.4602
	Edition          string                    `json:"edition,omitempty"`
	Arch             string                    `json:"arch,omitempty"`
	Channel          string                    `json:"channel,omitempty"`
	InstalledKBs     []string                  `json:"installed_kbs,omitempty"`
	PendingRebootKBs []string                  `json:"pending_reboot_kbs,omitempty"`
	PendingReboot    bool                      `json:"pending_reboot,omitempty"`
	Products         []WindowsProductInventory `json:"products,omitempty"`
	Now              time.Time                 `json:"now,omitempty"`
	MaxAge           time.Duration             `json:"max_age,omitempty"`
}

// WindowsMatchReport contains matched Windows vulnerabilities along with explicit
// confidence, incompleteness, KB resolution, and pending-reboot status.
type WindowsMatchReport struct {
	Vulnerabilities     []domain.Vulnerability `json:"vulnerabilities,omitempty"`
	Status              domain.ControlStatus   `json:"status"`
	Confidence          string                 `json:"confidence"`
	Inconclusive        bool                   `json:"inconclusive"`
	InconclusiveReasons []string               `json:"inconclusive_reasons,omitempty"`
	DBStatus            domain.VulnDBStatus    `json:"db_status"`
	ParsedBuild         *WindowsBuild          `json:"parsed_build,omitempty"`
	ResolvedByKB        map[string]string      `json:"resolved_by_kb,omitempty"`
	PendingRebootCount  int                    `json:"pending_reboot_count,omitempty"`
	ExploitedCount      int                    `json:"exploited_count,omitempty"`
	EvaluatedAdvisories int                    `json:"evaluated_advisories"`
	SkippedAdvisories   int                    `json:"skipped_advisories,omitempty"`
}

// MatchWindows matches a Windows host inventory against an offline MSRC/CSAF
// advisory database. Missing build/UBR, stale DB, or pending reboots degrade
// conservatively and never produce a false PASS.
func MatchWindows(host WindowsHostInventory, db WindowsAdvisoryDB) WindowsMatchReport {
	now := host.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxAge := host.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}

	report := WindowsMatchReport{
		Confidence:   "high",
		ResolvedByKB: map[string]string{},
		DBStatus:     evaluateWindowsDBStatus(db, now, maxAge),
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

	var parsedBuild *WindowsBuild
	if strings.TrimSpace(host.OSVersion) == "" {
		markInconclusive("windows OS version/build is missing; OS patch state cannot be verified")
	} else if wb, err := ParseWindowsBuild(host.OSVersion); err != nil {
		markInconclusive(fmt.Sprintf("windows OS version %q could not be parsed: %v", host.OSVersion, err))
	} else {
		wb.Edition = strings.TrimSpace(host.Edition)
		wb.Arch = normalizeWindowsArch(host.Arch)
		wb.Channel = strings.TrimSpace(host.Channel)
		parsedBuild = &wb
		report.ParsedBuild = parsedBuild
		if !wb.HasUBR {
			markInconclusive(fmt.Sprintf("windows OS build %s is missing UBR revision; exact cumulative update level is inconclusive", wb.String()))
		}
	}

	kbGraph := NewWindowsKBGraph(db.KBSupersedence)
	hostArch := normalizeWindowsArch(host.Arch)

	// Collect all installed KBs (active + pending-reboot) and track pending KBs.
	pendingKBSet := map[string]bool{}
	allKBs := make([]string, 0, len(host.InstalledKBs)+len(host.PendingRebootKBs))
	for _, rawKB := range host.InstalledKBs {
		if kb := NormalizeKB(rawKB); kb != "" {
			allKBs = append(allKBs, kb)
		}
	}
	for _, rawKB := range host.PendingRebootKBs {
		if kb := NormalizeKB(rawKB); kb != "" {
			pendingKBSet[kb] = true
			allKBs = append(allKBs, kb)
		}
	}

	productsByKind := map[string][]WindowsProductInventory{}
	for _, p := range host.Products {
		key := normalizeWindowsProduct(p.Product)
		productsByKind[key] = append(productsByKind[key], p)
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
		if v.RuntimeState == WindowsRuntimePendingReboot {
			report.PendingRebootCount++
		}
		report.Vulnerabilities = append(report.Vulnerabilities, v)
	}

	for _, rawAdv := range db.Advisories {
		if rawAdv.Withdrawn {
			report.SkippedAdvisories++
			continue
		}
		adv, ok := normalizeWindowsAdvisory(rawAdv, db.Source, db.KBSupersedence)
		if !ok {
			report.SkippedAdvisories++
			continue
		}

		if adv.Product == "windows" {
			if parsedBuild == nil {
				report.SkippedAdvisories++
				continue
			}
			if !windowsAdvisoryMatchesOS(adv, *parsedBuild, hostArch) {
				report.SkippedAdvisories++
				continue
			}
			report.EvaluatedAdvisories++

			kbResolved, viaKB, chain := resolveAnyKB(kbGraph, allKBs, adv.FixedKBs)
			if kbResolved {
				if host.PendingReboot || pendingKBSet[viaKB] {
					v := buildWindowsVuln(adv, "windows", parsedBuild.String(), adv.FixedBuild, WindowsRuntimePendingReboot, true,
						[]string{fmt.Sprintf("kb_installed_pending_reboot=%s", strings.Join(chain, "->"))})
					addVuln(v)
					continue
				}
				report.ResolvedByKB[windowsPrimaryID(adv)] = strings.Join(chain, "->")
				continue
			}

			if parsedBuild.HasUBR && adv.FixedUBR > 0 {
				if parsedBuild.UBR >= adv.FixedUBR {
					if host.PendingReboot {
						v := buildWindowsVuln(adv, "windows", parsedBuild.String(), adv.FixedBuild, WindowsRuntimePendingReboot, true,
							[]string{"pending_reboot_prevents_patch_activation"})
						addVuln(v)
					}
					continue
				}
				v := buildWindowsVuln(adv, "windows", parsedBuild.String(), adv.FixedBuild, RuntimeInstalled, false,
					[]string{fmt.Sprintf("installed_build=%s_below_fixed_build=%s", parsedBuild.String(), adv.FixedBuild)})
				addVuln(v)
				continue
			}

			if !parsedBuild.HasUBR {
				// UBR missing and no active KB resolved the advisory: never claim clean.
				v := buildWindowsVuln(adv, "windows", parsedBuild.String(), adv.FixedBuild, RuntimeExposureUnknown, false,
					[]string{"missing_windows_ubr_cannot_confirm_patch"})
				addVuln(v)
				continue
			}

			// Advisory specifies only KBs (no FixedUBR) and none were installed.
			v := buildWindowsVuln(adv, "windows", parsedBuild.String(), strings.Join(adv.FixedKBs, ","), RuntimeInstalled, false,
				[]string{"required_kb_not_installed"})
			addVuln(v)
			continue
		}

		// Non-OS Windows products: Office / Click-to-Run, .NET, Edge, OpenSSH-Win.
		prods := productsByKind[adv.Product]
		if len(prods) == 0 {
			report.SkippedAdvisories++
			continue
		}
		for _, prod := range prods {
			if !windowsProductMatches(adv, prod) {
				continue
			}
			if strings.TrimSpace(prod.Version) == "" || strings.EqualFold(strings.TrimSpace(prod.Version), "unknown") {
				markInconclusive(fmt.Sprintf("installed version missing for Windows product %q", adv.Product))
				report.SkippedAdvisories++
				continue
			}
			report.EvaluatedAdvisories++

			if adv.IntroducedVersion != "" && CompareWindowsVersion(prod.Version, adv.IntroducedVersion) < 0 {
				continue
			}
			if len(adv.FixedKBs) > 0 {
				if kbResolved, viaKB, chain := resolveAnyKB(kbGraph, allKBs, adv.FixedKBs); kbResolved {
					if host.PendingReboot || pendingKBSet[viaKB] {
						pkgName := prod.Name
						if pkgName == "" {
							pkgName = adv.Product
						}
						v := buildWindowsVuln(adv, pkgName, prod.Version, adv.FixedVersion, WindowsRuntimePendingReboot, true,
							[]string{fmt.Sprintf("kb_installed_pending_reboot=%s", strings.Join(chain, "->"))})
						addVuln(v)
					} else {
						report.ResolvedByKB[windowsPrimaryID(adv)] = strings.Join(chain, "->")
					}
					continue
				}
			}
			if adv.FixedVersion != "" && CompareWindowsVersion(prod.Version, adv.FixedVersion) >= 0 {
				continue
			}
			pkgName := prod.Name
			if pkgName == "" {
				pkgName = adv.Product
			}
			reason := fmt.Sprintf("installed_version=%s_below_fixed=%s", prod.Version, adv.FixedVersion)
			if adv.FixedVersion == "" {
				reason = "no_vendor_fix_version_available"
			}
			v := buildWindowsVuln(adv, pkgName, prod.Version, adv.FixedVersion, RuntimeInstalled, false, []string{reason})
			addVuln(v)
		}
	}

	sortCrossPlatformVulns(report.Vulnerabilities)

	switch {
	case len(report.Vulnerabilities) > 0:
		report.Status = domain.ControlFail
	case report.Inconclusive:
		report.Status = domain.ControlUnknown
	default:
		report.Status = domain.ControlPass
	}
	return report
}

func evaluateWindowsDBStatus(db WindowsAdvisoryDB, now time.Time, maxAge time.Duration) domain.VulnDBStatus {
	if len(db.Advisories) == 0 {
		return domain.VulnDBStatus{
			Available: false,
			Reason:    "offline Windows MSRC advisory database is empty or unavailable",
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
	reason := "offline Windows MSRC advisory database loaded"
	switch {
	case futureTS:
		reason = fmt.Sprintf("Windows advisory database updated_at (%s) is in the future beyond %s tolerance", db.UpdatedAt.UTC().Format(time.RFC3339), MaxClockSkew)
	case stale:
		reason = fmt.Sprintf("Windows advisory database is stale (%d hours old; threshold %d hours)", ageHours, int(maxAge.Hours()))
	case partial:
		reason = fmt.Sprintf("Windows advisory database contains %d invalid/unparsed record(s)", db.InvalidRecords)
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

func windowsAdvisoryMatchesOS(adv WindowsAdvisory, host WindowsBuild, hostArch string) bool {
	if adv.TargetBuild > 0 {
		if adv.TargetMajor > 0 && adv.TargetMajor != host.Major {
			return false
		}
		if adv.TargetMinor > 0 && adv.TargetMinor != host.Minor {
			return false
		}
		if adv.TargetBuild != host.Build {
			return false
		}
	}
	if adv.Arch != "" && hostArch != "" && adv.Arch != hostArch {
		return false
	}
	if adv.Edition != "" && host.Edition != "" && !strings.EqualFold(adv.Edition, host.Edition) {
		return false
	}
	if adv.Channel != "" && host.Channel != "" && !strings.EqualFold(adv.Channel, host.Channel) {
		return false
	}
	return true
}

func windowsProductMatches(adv WindowsAdvisory, prod WindowsProductInventory) bool {
	if adv.Channel != "" && strings.TrimSpace(prod.Channel) != "" &&
		!strings.EqualFold(strings.TrimSpace(adv.Channel), strings.TrimSpace(prod.Channel)) {
		return false
	}
	advArch := normalizeWindowsArch(adv.Arch)
	prodArch := normalizeWindowsArch(prod.Arch)
	if advArch != "" && prodArch != "" && advArch != prodArch {
		return false
	}
	return true
}

func resolveAnyKB(graph *WindowsKBGraph, installedKBs, fixedKBs []string) (bool, string, []string) {
	for _, target := range fixedKBs {
		if ok, via, chain := graph.Resolves(installedKBs, target); ok {
			return true, via, chain
		}
	}
	return false, "", nil
}

func windowsPrimaryID(adv WindowsAdvisory) string {
	if adv.CVE != "" {
		return adv.CVE
	}
	return adv.ID
}

func buildWindowsVuln(adv WindowsAdvisory, pkg, installedVer, fixedVer, runtimeState string, restartRequired bool, reasons []string) domain.Vulnerability {
	exploited := adv.Exploited || adv.KEV
	score := baseSeverityScore(adv.Severity)
	ctxReasons := append([]string{fmt.Sprintf("advisory_severity=%s", adv.Severity)}, reasons...)
	if exploited {
		score += 25
		ctxReasons = append(ctxReasons, "exploited_in_the_wild_or_kev")
	}
	if restartRequired {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	rem := windowsRemediation(adv, pkg, fixedVer, restartRequired)
	eco := "Windows"
	if adv.TargetBuild > 0 {
		eco = fmt.Sprintf("Windows:%d", adv.TargetBuild)
	} else if adv.Product != "" && adv.Product != "windows" {
		eco = "Windows:" + adv.Product
	}
	summary := adv.Summary
	if summary == "" {
		summary = adv.Title
	}
	return domain.Vulnerability{
		ID:               windowsPrimaryID(adv),
		Package:          pkg,
		InstalledVersion: installedVer,
		FixedVersion:     fixedVer,
		Distro:           "windows",
		Ecosystem:        eco,
		Severity:         adv.Severity,
		SeveritySource:   adv.AdvisorySource,
		AdvisorySource:   adv.AdvisorySource,
		Summary:          summary,
		References:       adv.References,
		Remediation:      rem,
		ContextPriority:  score,
		RuntimeState:     runtimeState,
		KnownExploited:   exploited,
		RestartRequired:  restartRequired,
		ContextReasons:   ctxReasons,
	}
}

func windowsRemediation(adv WindowsAdvisory, pkg, fixedVer string, restartRequired bool) string {
	if restartRequired {
		return fmt.Sprintf("Reboot Windows to activate the installed security update for %s.", pkg)
	}
	if len(adv.FixedKBs) > 0 {
		return fmt.Sprintf("Install Windows security update %s (or a superseding cumulative update) and reboot.", strings.Join(adv.FixedKBs, " / "))
	}
	if fixedVer != "" {
		return fmt.Sprintf("Update %s to version %s or later.", pkg, fixedVer)
	}
	return fmt.Sprintf("Apply vendor security updates or mitigations for %s.", pkg)
}

func sortCrossPlatformVulns(vulns []domain.Vulnerability) {
	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].KnownExploited != vulns[j].KnownExploited {
			return vulns[i].KnownExploited
		}
		if sevRank(vulns[i].Severity) != sevRank(vulns[j].Severity) {
			return sevRank(vulns[i].Severity) < sevRank(vulns[j].Severity)
		}
		if vulns[i].ContextPriority != vulns[j].ContextPriority {
			return vulns[i].ContextPriority > vulns[j].ContextPriority
		}
		if vulns[i].Package != vulns[j].Package {
			return vulns[i].Package < vulns[j].Package
		}
		return vulns[i].ID < vulns[j].ID
	})
}
