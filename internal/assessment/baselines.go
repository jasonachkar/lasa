// Package assessment implements LASA's explicit security control catalog,
// selectable security baselines, custom organizational policies, and strict
// security verdict calculation.
package assessment

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"gopkg.in/yaml.v3"
)

// PolicyFile represents an optional organizational baseline policy loaded via
// --baseline-file, supporting composable overlays and expiring exceptions.
type PolicyFile struct {
	APIVersion         string            `yaml:"apiVersion"`
	Name               string            `yaml:"name"`
	Extends            string            `yaml:"extends"`
	Overlays           []string          `yaml:"overlays,omitempty"`
	MinAssurance       string            `yaml:"min_assurance,omitempty"`
	ControlAssurance   map[string]string `yaml:"control_assurance,omitempty"`
	MinCoveragePercent int               `yaml:"min_coverage_percent,omitempty"`
	RequireSeverity    string            `yaml:"require_severity,omitempty"`
	MaxFreshnessHours  int               `yaml:"max_freshness_hours,omitempty"`
	Require            []string          `yaml:"require"`
	Optional           []string          `yaml:"optional"`
	Exclude            []ExcludedEntry   `yaml:"exclude"`
}

// ParseAssuranceLevel maps a canonical assurance level string to AssuranceLevel.
func ParseAssuranceLevel(raw string) domain.AssuranceLevel {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "declared_config", "1":
		return domain.AssuranceDeclaredConfig
	case "runtime_observed", "2":
		return domain.AssuranceRuntimeObserved
	case "cross_validated", "3":
		return domain.AssuranceCrossValidated
	case "kernel_enforced", "4":
		return domain.AssuranceKernelEnforced
	case "trusted_attested", "5":
		return domain.AssuranceTrustedAttested
	default:
		return domain.AssuranceNone
	}
}

// RequiredAssuranceLevel returns the minimum required assurance for controlID.
func (p *PolicyFile) RequiredAssuranceLevel(controlID string) domain.AssuranceLevel {
	if p == nil {
		return domain.AssuranceNone
	}
	base := ParseAssuranceLevel(p.MinAssurance)
	if specific, ok := p.ControlAssurance[strings.ToUpper(strings.TrimSpace(controlID))]; ok {
		if lvl := ParseAssuranceLevel(specific); lvl > base {
			return lvl
		}
	}
	return base
}

// ExcludedEntry documents an explicit control exclusion with a required reason
// and optional expiry timestamp (YYYY-MM-DD or RFC3339) so excluded controls
// remain visible in policy accounting and automatically expire.
type ExcludedEntry struct {
	ID      string `yaml:"id"`
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires,omitempty"`
}

// ValidBaselines enumerates all built-in security baselines across Linux (6),
// Windows (10), and macOS (8), plus the "auto" selector.
var ValidBaselines = map[string]bool{
	"auto": true,
	// Linux baselines (6)
	"general":     true,
	"workstation": true,
	"server":      true,
	"hardened":    true,
	"container":   true,
	"wsl":         true,
	// Windows baselines (10)
	"windows-workstation":       true,
	"windows-developer":         true,
	"windows-enterprise":        true,
	"windows-server":            true,
	"windows-server-core":       true,
	"windows-domain-controller": true,
	"windows-high-security":     true,
	"windows-cloud-server":      true,
	"windows-vm":                true,
	"windows-container-host":    true,
	// macOS baselines (8)
	"macos-personal":      true,
	"macos-developer":     true,
	"macos-enterprise":    true,
	"macos-high-security": true,
	"macos-build-agent":   true,
	"macos-vm":            true,
	"macos-intel":         true,
	"macos-apple-silicon": true,
}

// IsValidBaseline reports whether name is a recognized built-in baseline.
func IsValidBaseline(name string) bool {
	return ValidBaselines[strings.ToLower(strings.TrimSpace(name))]
}

// NamedOverlayControls maps composable workload/environment overlays and
// cross-platform baseline overlays to extra mandatory control IDs across Linux,
// Windows, and macOS profiles.
var NamedOverlayControls = map[string][]string{
	// Linux workload/environment overlays (12)
	"general":         {"LASA-KRN-001", "LASA-SSH-001", "LASA-SUDO-001", "LASA-AUTH-013"},
	"hardened":        {"LASA-KRN-021", "LASA-KRN-022", "LASA-KRN-023", "LASA-KRN-026", "LASA-SVC-005", "LASA-SVC-006", "LASA-MAC-005", "LASA-MAC-006"},
	"internet-facing": {"LASA-TLS-001", "LASA-TLS-002", "LASA-TLS-003", "LASA-WKL-001", "LASA-WKL-009", "LASA-WKL-012", "LASA-SSH-009", "LASA-SSH-018"},
	"bastion":         {"LASA-SSH-009", "LASA-SSH-018", "LASA-SSH-013", "LASA-SSH-020", "LASA-LOG-008", "LASA-KRN-026"},
	"database":        {"LASA-WKL-002", "LASA-WKL-016", "LASA-WKL-017", "LASA-WKL-018", "LASA-WKL-020", "LASA-TLS-001", "LASA-CRED-001", "LASA-MNT-008"},
	"ci-runner":       {"LASA-WKL-007", "LASA-WKL-040", "LASA-WKL-041", "LASA-WKL-042", "LASA-WKL-043", "LASA-SUDO-012", "LASA-CRED-002", "LASA-ELF-002"},
	"workstation":     {"LASA-DSK-001", "LASA-DSK-003", "LASA-DSK-004", "LASA-DSK-005", "LASA-MNT-008", "LASA-CRED-002"},
	"cloud-vm":        {"LASA-CLD-001", "LASA-CLD-002", "LASA-CLD-003", "LASA-CLD-004", "LASA-SSH-013", "LASA-CRED-002"},
	"container-host":  {"LASA-SUDO-012", "LASA-CTR-001", "LASA-CTR-002", "LASA-CTR-003", "LASA-CTR-004"},
	"k8s-node":        {"LASA-CRED-001", "LASA-CRED-002", "LASA-KRN-021", "LASA-KRN-026", "LASA-ELF-001"},
	"wsl":             {"LASA-WSL-001", "LASA-WSL-002", "LASA-WSL-007"},
	"high-assurance":  {"LASA-KRN-021", "LASA-KRN-022", "LASA-KRN-023", "LASA-KRN-026", "LASA-KRN-030", "LASA-KRN-032", "LASA-BOOT-005", "LASA-MAC-006", "LASA-LOG-008"},
	// Windows baseline overlays (10)
	"windows-workstation":       {"LASA-WIN-BOOT-001", "LASA-WIN-DEF-002", "LASA-WIN-FW-001", "LASA-WIN-FW-002", "LASA-WIN-FW-003", "LASA-WIN-ACCT-014", "LASA-WIN-STOR-001"},
	"windows-developer":         {"LASA-WIN-BOOT-001", "LASA-WIN-DEF-002", "LASA-WIN-FW-003", "LASA-WIN-ACCT-014", "LASA-WIN-AUTH-005", "LASA-WIN-SMB-001"},
	"windows-enterprise":        {"LASA-WIN-BOOT-001", "LASA-WIN-BOOT-004", "LASA-WIN-BOOT-005", "LASA-WIN-DEF-002", "LASA-WIN-DEF-005", "LASA-WIN-AUTH-005", "LASA-WIN-AUTH-006", "LASA-WIN-AUD-013"},
	"windows-server":            {"LASA-WIN-BOOT-001", "LASA-WIN-DEF-002", "LASA-WIN-FW-001", "LASA-WIN-REM-002", "LASA-WIN-SMB-001", "LASA-WIN-SMB-003", "LASA-WIN-SVC-001", "LASA-WIN-SVC-004", "LASA-WIN-TLS-002", "LASA-WIN-TLS-003"},
	"windows-server-core":       {"LASA-WIN-BOOT-001", "LASA-WIN-DEF-002", "LASA-WIN-FW-001", "LASA-WIN-SMB-001", "LASA-WIN-SMB-003", "LASA-WIN-SVC-004", "LASA-WIN-AUD-013"},
	"windows-domain-controller": {"LASA-WIN-BOOT-001", "LASA-WIN-BOOT-005", "LASA-WIN-AUTH-005", "LASA-WIN-AUTH-006", "LASA-WIN-SMB-001", "LASA-WIN-SMB-003", "LASA-WIN-SVC-007", "LASA-WIN-AUD-013"},
	"windows-high-security":     {"LASA-WIN-BOOT-001", "LASA-WIN-BOOT-004", "LASA-WIN-BOOT-005", "LASA-WIN-DEF-002", "LASA-WIN-DEF-005", "LASA-WIN-AUTH-005", "LASA-WIN-AUTH-006", "LASA-WIN-EXEC-001", "LASA-WIN-STOR-001", "LASA-WIN-TLS-002", "LASA-WIN-TLS-003"},
	"windows-cloud-server":      {"LASA-WIN-BOOT-001", "LASA-WIN-DEF-002", "LASA-WIN-FW-003", "LASA-WIN-REM-002", "LASA-WIN-SMB-001", "LASA-WIN-TLS-002", "LASA-WIN-TLS-003"},
	"windows-vm":                {"LASA-WIN-DEF-002", "LASA-WIN-FW-002", "LASA-WIN-FW-003", "LASA-WIN-AUTH-005", "LASA-WIN-SMB-001", "LASA-WIN-SVC-001"},
	"windows-container-host":    {"LASA-WIN-DEF-002", "LASA-WIN-FW-001", "LASA-WIN-SMB-001", "LASA-WIN-VIRT-007", "LASA-WIN-VIRT-008"},
	// macOS baseline overlays (8)
	"macos-personal":      {"LASA-MACOS-BOOT-010", "LASA-MACOS-GK-001", "LASA-MACOS-STOR-001", "LASA-MACOS-FW-001", "LASA-MACOS-BRW-001"},
	"macos-developer":     {"LASA-MACOS-BOOT-010", "LASA-MACOS-GK-001", "LASA-MACOS-STOR-001", "LASA-MACOS-FW-001", "LASA-MACOS-WKL-007", "LASA-MACOS-WKL-008"},
	"macos-enterprise":    {"LASA-MACOS-BOOT-010", "LASA-MACOS-BOOT-015", "LASA-MACOS-GK-001", "LASA-MACOS-STOR-001", "LASA-MACOS-FW-001", "LASA-MACOS-FW-002", "LASA-MACOS-LOG-003", "LASA-MACOS-LOG-012"},
	"macos-high-security": {"LASA-MACOS-BOOT-006", "LASA-MACOS-BOOT-010", "LASA-MACOS-BOOT-015", "LASA-MACOS-GK-001", "LASA-MACOS-STOR-001", "LASA-MACOS-FW-001", "LASA-MACOS-FW-002", "LASA-MACOS-SSH-002", "LASA-MACOS-SSH-003", "LASA-MACOS-SHR-001", "LASA-MACOS-SHR-010"},
	"macos-build-agent":   {"LASA-MACOS-BOOT-010", "LASA-MACOS-GK-001", "LASA-MACOS-FW-001", "LASA-MACOS-SSH-002", "LASA-MACOS-SSH-003", "LASA-MACOS-LNCH-001", "LASA-MACOS-WKL-010"},
	"macos-vm":            {"LASA-MACOS-BOOT-010", "LASA-MACOS-GK-001", "LASA-MACOS-FW-001", "LASA-MACOS-SSH-002", "LASA-MACOS-FS-001"},
	"macos-intel":         {"LASA-MACOS-BOOT-007", "LASA-MACOS-BOOT-008", "LASA-MACOS-BOOT-009", "LASA-MACOS-BOOT-010", "LASA-MACOS-STOR-001"},
	"macos-apple-silicon": {"LASA-MACOS-BOOT-006", "LASA-MACOS-BOOT-010", "LASA-MACOS-BOOT-015", "LASA-MACOS-GK-001", "LASA-MACOS-STOR-001", "LASA-MACOS-FW-001"},
}

// ParseExpiry parses YYYY-MM-DD or RFC3339 expiry timestamps on ExcludedEntry.
func ParseExpiry(raw string) (time.Time, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC().Add(24*time.Hour - time.Second), true, nil
	}
	return time.Time{}, false, fmt.Errorf("invalid expiry %q (use YYYY-MM-DD or RFC3339)", raw)
}

// LoadPolicyFile reads and validates a custom organizational baseline YAML file.
func LoadPolicyFile(path string) (*PolicyFile, error) {
	const maxPolicyBytes = 512 << 10
	f, err := os.Open(path) // #nosec G304 -- explicitly supplied by user via --baseline-file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline policy path %q is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPolicyBytes {
		return nil, fmt.Errorf("baseline policy file exceeds 512 KiB limit")
	}
	var pf PolicyFile
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&pf); err != nil {
		return nil, fmt.Errorf("decode baseline policy: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("baseline must contain one YAML document")
	}
	if err := pf.normalize(); err != nil {
		return nil, err
	}
	if pf.APIVersion != "" && pf.APIVersion != "lasa.baseline/v1" {
		return nil, fmt.Errorf("unsupported baseline apiVersion %q (expected lasa.baseline/v1)", pf.APIVersion)
	}
	if strings.TrimSpace(pf.MinAssurance) != "" && ParseAssuranceLevel(pf.MinAssurance) == domain.AssuranceNone {
		return nil, fmt.Errorf("unrecognized baseline min_assurance %q", pf.MinAssurance)
	}
	if len(pf.ControlAssurance) > 0 {
		norm := make(map[string]string, len(pf.ControlAssurance))
		for k, v := range pf.ControlAssurance {
			ck := strings.ToUpper(strings.TrimSpace(k))
			if ck == "" {
				return nil, fmt.Errorf("baseline policy control_assurance contains empty control ID")
			}
			if ParseAssuranceLevel(v) == domain.AssuranceNone {
				return nil, fmt.Errorf("baseline policy control_assurance[%s]: unrecognized assurance level %q", ck, v)
			}
			norm[ck] = strings.ToLower(strings.TrimSpace(v))
		}
		pf.ControlAssurance = norm
	}
	reqSet := map[string]bool{}
	for _, r := range pf.Require {
		reqSet[strings.ToUpper(strings.TrimSpace(r))] = true
	}
	for _, ov := range pf.Overlays {
		ovKey := strings.ToLower(strings.TrimSpace(ov))
		if _, ok := NamedOverlayControls[ovKey]; !ok {
			return nil, fmt.Errorf("unknown baseline overlay %q", ov)
		}
	}
	for _, ex := range pf.Exclude {
		id := strings.ToUpper(strings.TrimSpace(ex.ID))
		if id == "" || strings.TrimSpace(ex.Reason) == "" {
			return nil, fmt.Errorf("baseline policy exclude entries require both id and reason")
		}
		if reqSet[id] {
			return nil, fmt.Errorf("baseline policy conflict: control %s appears in both require and exclude", id)
		}
		if _, _, err := ParseExpiry(ex.Expires); err != nil {
			return nil, fmt.Errorf("baseline policy exclude %s: %w", id, err)
		}
	}
	return &pf, nil
}

// ResolveBaseline selects the effective security baseline from an explicit
// user request or OS- and platform-aware auto-detection.
func ResolveBaseline(requested string, p *domain.PlatformInfo) (name string, autoDetected bool) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req != "" && req != "auto" {
		return req, false
	}
	if p != nil {
		fam := strings.ToLower(strings.TrimSpace(p.DistroFamily))
		id := strings.ToLower(strings.TrimSpace(p.DistroID))
		ver := strings.ToLower(strings.TrimSpace(p.DistroVersion))
		env := strings.ToLower(strings.TrimSpace(p.Environment))
		initSys := strings.ToLower(strings.TrimSpace(p.InitSystem))
		arch := strings.ToLower(strings.TrimSpace(p.Arch))

		if fam == "windows" || strings.HasPrefix(id, "windows") || initSys == "scm" {
			if strings.Contains(id, "server") || strings.Contains(ver, "server") ||
				strings.Contains(env, "server") || strings.Contains(env, "domain-controller") || env == "dc" {
				return "windows-server", true
			}
			return "windows-workstation", true
		}

		if fam == "darwin" || id == "macos" || id == "darwin" || strings.HasPrefix(id, "macos") || initSys == "launchd" {
			if arch == "arm64" || arch == "aarch64" {
				return "macos-apple-silicon", true
			}
			return "macos-personal", true
		}

		switch p.Environment {
		case "wsl1", "wsl2":
			return "wsl", true
		case "container", "rootless-container":
			return "container", true
		}
	}
	return "general", true
}

// ComputeAssessment aggregates per-domain summaries and produces a strict
// security verdict where missing, unknown, or errored mandatory controls never
// produce a passing verdict.
func ComputeAssessment(baseline string, autoDetected bool, results []domain.ControlResult) domain.BaselineAssessment {
	a := domain.BaselineAssessment{
		Baseline:     baseline,
		AutoDetected: autoDetected,
	}
	byDomain := map[string]*domain.DomainSummary{}

	for _, r := range results {
		a.TotalControls++
		ds := byDomain[r.Domain]
		if ds == nil {
			ds = &domain.DomainSummary{Domain: r.Domain}
			byDomain[r.Domain] = ds
		}
		ds.Total++
		if r.Mandatory && r.Status != domain.ControlNotApplicable {
			a.MandatoryControls++
		}
		switch r.Status {
		case domain.ControlPass:
			a.Passed++
			ds.Passed++
		case domain.ControlFail:
			a.Failed++
			ds.Failed++
			if r.Mandatory {
				a.MandatoryFailed++
			}
		case domain.ControlUnknown:
			a.Unknown++
			ds.Unknown++
			if r.Mandatory {
				a.MandatoryUnknown++
			}
		case domain.ControlNotApplicable:
			a.NotApplicable++
			ds.NotApplicable++
		case domain.ControlError:
			a.Errors++
			ds.Errors++
			if r.Mandatory {
				a.MandatoryErrors++
			}
		case domain.ControlNotAssessed:
			a.NotAssessed++
			ds.NotAssessed++
			if r.Mandatory {
				a.MandatoryUnknown++
			}
		}
	}

	domains := make([]string, 0, len(byDomain))
	for d := range byDomain {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, d := range domains {
		a.DomainSummary = append(a.DomainSummary, *byDomain[d])
	}

	switch {
	case a.MandatoryFailed > 0:
		a.Verdict = domain.VerdictFail
		a.VerdictReason = fmt.Sprintf("%d mandatory control(s) failed under the %s baseline", a.MandatoryFailed, baseline)
	case a.MandatoryErrors > 0 || a.MandatoryUnknown > 0:
		a.Verdict = domain.VerdictInconclusive
		a.VerdictReason = fmt.Sprintf("%d mandatory control(s) could not be evaluated (%d unknown, %d error) under the %s baseline",
			a.MandatoryUnknown+a.MandatoryErrors, a.MandatoryUnknown, a.MandatoryErrors, baseline)
	case a.MandatoryControls == 0:
		a.Verdict = domain.VerdictInconclusive
		a.VerdictReason = fmt.Sprintf("no applicable mandatory controls were evaluated under the %s baseline", baseline)
	default:
		a.Verdict = domain.VerdictPass
		a.VerdictReason = fmt.Sprintf("all %d applicable mandatory control(s) passed under the %s baseline", a.MandatoryControls, baseline)
	}
	return a
}
