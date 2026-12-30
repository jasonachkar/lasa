package vuln

import (
	json "encoding/json/v2"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/storage"
)

// Explicit runtime vulnerability classification states.
const (
	RuntimeInstalled           = "installed"
	RuntimeObservedRunning     = "observed_running"
	RuntimePotentiallyExposed  = "potentially_exposed"
	RuntimeExposureUnknown     = "exposure_unknown"
	RuntimeFixInstalledStale   = "fix_installed_runtime_stale"
	RuntimeVerifiedRemediation = "verified_remediation"
)

// ThreatIntelCatalog holds optional offline-loaded CISA KEV and FIRST EPSS
// enrichment records. Ordinary scans never fetch these over the network.
type ThreatIntelCatalog struct {
	KEV           map[string]bool    `json:"kev,omitempty"`
	EPSS          map[string]float64 `json:"epss,omitempty"`
	KEVAvailable  bool               `json:"kev_available"`
	EPSSAvailable bool               `json:"epss_available"`
	EPSSUpdatedAt time.Time          `json:"epss_updated_at,omitzero"`
	UpdatedAt     time.Time          `json:"updated_at,omitempty"`
}

// LoadThreatIntelCatalog loads optional offline KEV (kev.json) and EPSS
// (epss.json) catalogs from the same local directory as dbPath without making
// any network requests. Missing files leave KEVAvailable/EPSSAvailable = false
// (never claiming a CVE is not exploited or has 0.0 probability).
func LoadThreatIntelCatalog(dbPath string) *ThreatIntelCatalog {
	if strings.TrimSpace(dbPath) == "" {
		dbPath = DefaultDBPath()
	}
	dir := filepath.Dir(dbPath)
	cat := &ThreatIntelCatalog{
		KEV:  map[string]bool{},
		EPSS: map[string]float64{},
	}
	if raw, err := storage.Read(filepath.Join(dir, "kev.json"), 16<<20); err == nil {
		var doc struct {
			UpdatedAt       time.Time `json:"updated_at"`
			DateReleased    time.Time `json:"dateReleased"`
			Vulnerabilities []struct {
				CVEID string `json:"cveID"`
			} `json:"vulnerabilities"`
			CVEs []string `json:"cves"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			for _, v := range doc.Vulnerabilities {
				if v.CVEID != "" {
					cat.KEV[strings.ToUpper(strings.TrimSpace(v.CVEID))] = true
				}
			}
			for _, id := range doc.CVEs {
				if id != "" {
					cat.KEV[strings.ToUpper(strings.TrimSpace(id))] = true
				}
			}
			if len(cat.KEV) > 0 {
				cat.KEVAvailable = true
				if doc.UpdatedAt.IsZero() {
					doc.UpdatedAt = doc.DateReleased
				}
				if !doc.UpdatedAt.IsZero() {
					cat.UpdatedAt = doc.UpdatedAt
				}
			}
		}
	}
	if raw, err := storage.Read(filepath.Join(dir, "epss.json"), 16<<20); err == nil {
		var doc struct {
			Scores    map[string]float64 `json:"scores"`
			UpdatedAt time.Time          `json:"updated_at"`
		}
		if json.Unmarshal(raw, &doc) == nil && len(doc.Scores) > 0 {
			for k, v := range doc.Scores {
				if v >= 0 && v <= 1 {
					cat.EPSS[strings.ToUpper(strings.TrimSpace(k))] = v
				}
			}
			cat.EPSSAvailable = len(cat.EPSS) > 0
			cat.EPSSUpdatedAt = doc.UpdatedAt
		}
	}
	if !cat.KEVAvailable && !cat.EPSSAvailable {
		return nil
	}
	return cat
}

// PrioritizedVulnerability pairs a matched vulnerability with transparent,
// evidence-backed local runtime exposure and threat intelligence factors.
type PrioritizedVulnerability struct {
	Vulnerability   domain.Vulnerability `json:"vulnerability"`
	ContextScore    int                  `json:"context_score"` // 0..100
	RuntimeState    string               `json:"runtime_state"`
	RunningProcess  bool                 `json:"running_process"`
	NetworkListener bool                 `json:"network_listener"`
	PrivilegedProc  bool                 `json:"privileged_process"`
	KnownExploited  bool                 `json:"known_exploited"`
	EPSSScore       float64              `json:"epss_score,omitempty"`
	RestartRequired bool                 `json:"restart_required,omitempty"`
	ContextReasons  []string             `json:"context_reasons"`
}

// EnrichSnapshot enriches snap.Vulnerabilities in-place with runtime execution
// context, listener exposure, privilege context, and optional offline KEV/EPSS.
// Authoritative vendor Severity is NEVER overwritten by local ContextPriority.
func EnrichSnapshot(snap *domain.Snapshot, intel *ThreatIntelCatalog) []PrioritizedVulnerability {
	prioritized := PrioritizeWithContext(snap, intel)
	if snap == nil || len(prioritized) != len(snap.Vulnerabilities) {
		return prioritized
	}
	for i, pv := range prioritized {
		snap.Vulnerabilities[i].ContextPriority = pv.ContextScore
		snap.Vulnerabilities[i].RuntimeState = pv.RuntimeState
		snap.Vulnerabilities[i].RunningProcesses = pv.Vulnerability.RunningProcesses
		snap.Vulnerabilities[i].ExposedListeners = pv.Vulnerability.ExposedListeners
		snap.Vulnerabilities[i].Confinement = pv.Vulnerability.Confinement
		snap.Vulnerabilities[i].KnownExploited = pv.KnownExploited
		snap.Vulnerabilities[i].EPSSScore = pv.EPSSScore
		snap.Vulnerabilities[i].RestartRequired = pv.RestartRequired
		snap.Vulnerabilities[i].ContextReasons = pv.ContextReasons
	}
	return prioritized
}

// PrioritizeWithContext enriches matched distribution vulnerabilities with
// actual local execution state without making unsupported assumptions:
//   - Process-name matches are explicitly tagged as low-confidence hints.
//   - Seccomp presence is recorded informatively but NEVER blindly reduces risk score.
//   - Global firewall active state is NEVER assumed to protect every listener.
//   - fix_installed_runtime_stale is emitted ONLY when installed version >= FixedVersion
//     AND a positively associated running process still executes a deleted binary.
func PrioritizeWithContext(snap *domain.Snapshot, intel *ThreatIntelCatalog) []PrioritizedVulnerability {
	if snap == nil || len(snap.Vulnerabilities) == 0 {
		return nil
	}

	listeningByOwner := map[string][]string{}
	nonLoopbackByOwner := map[string][]string{}
	for _, s := range snap.Sockets {
		st := strings.ToLower(s.State)
		if st != "listen" && st != "listening" && st != "0a" && st != "bound" {
			continue
		}
		ep := fmt.Sprintf("%s:%s:%d", s.Protocol, s.Address, s.Port)
		isLoop := domain.IsLoopbackAddr(s.Address)
		for _, ow := range s.Owners {
			listeningByOwner[ow] = append(listeningByOwner[ow], ep)
			if !isLoop {
				nonLoopbackByOwner[ow] = append(nonLoopbackByOwner[ow], ep)
			}
		}
	}

	procObserved := len(snap.Processes) > 0

	type procActivity struct {
		running      bool
		listening    bool
		nonLoopback  bool
		privileged   bool
		seccompSeen  bool
		staleDeleted bool
		procNames    map[string]bool
		listeners    map[string]bool
	}
	byName := map[string]*procActivity{}
	for _, p := range snap.Processes {
		keys := []string{strings.ToLower(p.Name)}
		if p.Executable != "" {
			cleanExe := strings.TrimSuffix(p.Executable, " (deleted)")
			keys = append(keys, strings.ToLower(filepath.Base(cleanExe)))
		}
		isList := len(listeningByOwner[p.ID]) > 0
		isNonLoop := len(nonLoopbackByOwner[p.ID]) > 0
		isPriv := p.Identity.UID[1] == 0 || p.Capabilities["CapEff"] != 0 || p.Capabilities["eff"] != 0
		isConf := p.Seccomp > 0
		isDeleted := strings.HasSuffix(p.Executable, " (deleted)")
		for _, k := range keys {
			if k == "" {
				continue
			}
			act := byName[k]
			if act == nil {
				act = &procActivity{procNames: map[string]bool{}, listeners: map[string]bool{}}
				byName[k] = act
			}
			act.running = true
			act.listening = act.listening || isList
			act.nonLoopback = act.nonLoopback || isNonLoop
			act.privileged = act.privileged || isPriv
			act.seccompSeen = act.seccompSeen || isConf
			act.staleDeleted = act.staleDeleted || isDeleted
			act.procNames[fmt.Sprintf("%s(pid=%d)", p.Name, p.PID)] = true
			for _, ep := range nonLoopbackByOwner[p.ID] {
				act.listeners[ep] = true
			}
		}
	}

	out := make([]PrioritizedVulnerability, 0, len(snap.Vulnerabilities))
	for _, v := range snap.Vulnerabilities {
		pv := PrioritizedVulnerability{
			Vulnerability: v,
			ContextScore:  baseSeverityScore(v.Severity), KnownExploited: v.KnownExploited, EPSSScore: clamp01(v.EPSSScore),
		}
		pv.ContextReasons = append(pv.ContextReasons, fmt.Sprintf("advisory_severity=%s", v.Severity))

		pkgLow := strings.ToLower(v.Package)
		procSet := map[string]bool{}
		listenerSet := map[string]bool{}
		anySeccomp := false
		anyNonLoop := false
		anyStale := false
		for procName, act := range byName {
			if packageMatchesProcess(pkgLow, procName) {
				pv.RunningProcess = pv.RunningProcess || act.running
				pv.NetworkListener = pv.NetworkListener || act.listening
				anyNonLoop = anyNonLoop || act.nonLoopback
				pv.PrivilegedProc = pv.PrivilegedProc || act.privileged
				anySeccomp = anySeccomp || act.seccompSeen
				anyStale = anyStale || act.staleDeleted
				for pn := range act.procNames {
					procSet[pn] = true
				}
				for ep := range act.listeners {
					listenerSet[ep] = true
				}
			}
		}

		for pn := range procSet {
			pv.Vulnerability.RunningProcesses = append(pv.Vulnerability.RunningProcesses, pn)
		}
		sort.Strings(pv.Vulnerability.RunningProcesses)
		for ep := range listenerSet {
			pv.Vulnerability.ExposedListeners = append(pv.Vulnerability.ExposedListeners, ep)
		}
		sort.Strings(pv.Vulnerability.ExposedListeners)

		installedFixed := v.FixedVersion != "" && v.InstalledVersion != "" && Compare(v.Ecosystem, v.InstalledVersion, v.FixedVersion) >= 0

		switch {
		case !procObserved:
			pv.RuntimeState = RuntimeExposureUnknown
			pv.ContextReasons = append(pv.ContextReasons, "process_inventory_unavailable")
		case installedFixed && anyStale:
			pv.RuntimeState = RuntimeFixInstalledStale
			pv.RestartRequired = true
			pv.ContextReasons = append(pv.ContextReasons, "installed_version_fixed_but_running_deleted_binary")
		case anyNonLoop:
			pv.RuntimeState = RuntimePotentiallyExposed
		case pv.RunningProcess:
			pv.RuntimeState = RuntimeObservedRunning
		default:
			pv.RuntimeState = RuntimeInstalled
		}

		if pv.RunningProcess {
			pv.ContextScore += 10
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_running(match_confidence=process_name_hint)")
		}
		if pv.NetworkListener {
			pv.ContextScore += 15
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_has_listener")
		}
		if pv.PrivilegedProc {
			pv.ContextScore += 10
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_privileged")
		}
		if anySeccomp {
			pv.Vulnerability.Confinement = "seccomp_present(policy_not_modeled)"
			pv.ContextReasons = append(pv.ContextReasons, "seccomp_present_not_discounted")
		} else if pv.RunningProcess {
			pv.Vulnerability.Confinement = "unconfined_or_unknown"
		}
		if v.FixedVersion != "" {
			pv.ContextReasons = append(pv.ContextReasons, "vendor_fix_available="+v.FixedVersion)
		}
		if v.KnownExploited {
			pv.ContextScore += 20
			pv.ContextReasons = append(pv.ContextReasons, "vendor_reported_exploitation")
		}
		if intel != nil {
			cveKey := strings.ToUpper(strings.TrimSpace(v.ID))
			if intel.KEV[cveKey] {
				if !pv.KnownExploited {
					pv.ContextScore += 20
				}
				pv.KnownExploited = true
				pv.ContextReasons = append(pv.ContextReasons, "cisa_kev_listed")
			}
			if epss, ok := intel.EPSS[cveKey]; ok && epss > 0 {
				pv.EPSSScore = epss
				if epss >= 0.5 {
					pv.ContextScore += 10
					pv.ContextReasons = append(pv.ContextReasons, fmt.Sprintf("epss=%.2f(high)", epss))
				}
			}
		} else {
			pv.ContextReasons = append(pv.ContextReasons, "kev_epss_offline_catalog_unavailable")
		}
		explainPriority(snap, intel, &pv)
		if pv.ContextScore > 100 {
			pv.ContextScore = 100
		}
		out = append(out, pv)
	}
	return out
}

// A process-name hint cannot establish an installed build, effective
// reachability or mitigation. The risk index is a separate triage input
// alongside the existing runtime context score.
func explainPriority(s *domain.Snapshot, intel *ThreatIntelCatalog, p *PrioritizedVulnerability) {
	at := s.Started
	if at.IsZero() {
		at = time.Now().UTC()
	}
	v := p.Vulnerability
	input := ApplicabilityInput{Severity: strings.ToLower(v.Severity), EvaluatedAt: at, EvidenceConfidence: "low", Intel: IntelMetadata{EPSSScore: p.EPSSScore, MaxIntelAgeDays: int(DefaultMaxAge / (24 * time.Hour))}}
	if db := s.VulnDB; db != nil {
		input.VersionMatched = db.Available && !db.Partial && v.InstalledVersion != "" && v.Package != "" && v.AdvisorySource != ""
		input.Intel.IntelUpdatedAt = db.UpdatedAt
		if db.Stale || db.FutureTimestamp {
			p.ContextReasons = append(p.ContextReasons, "advisory_database_stale_or_future_dated")
		}
	}
	if intel != nil {
		key := strings.ToUpper(strings.TrimSpace(v.ID))
		input.Intel.CISAKEV = intel.KEV[key]
		for _, src := range []struct {
			label     string
			available bool
			at        time.Time
		}{{"kev", intel.KEVAvailable, intel.UpdatedAt}, {"epss", intel.EPSSAvailable, intel.EPSSUpdatedAt}} {
			switch {
			case !src.available:
				p.ContextReasons = append(p.ContextReasons, src.label+"_unavailable")
			case src.at.IsZero():
				p.ContextReasons = append(p.ContextReasons, src.label+"_freshness_unknown")
			default:
				p.ContextReasons = append(p.ContextReasons, src.label+"_updated_at="+src.at.UTC().Format(time.RFC3339))
				if src.at.After(at) || at.Sub(src.at) >= DefaultMaxAge {
					p.ContextReasons = append(p.ContextReasons, src.label+"_stale_or_future_dated")
					input.Intel.IntelUpdatedAt = src.at
				}
			}
		}
	}
	risk := AssessApplicabilityAndRPI(input)
	p.ContextReasons = append(p.ContextReasons, "applicability="+string(risk.Applicability), fmt.Sprintf("advisory_triage_%s=%d/100", risk.Version, risk.Score))
	p.ContextReasons = append(p.ContextReasons, risk.PriorityChangers...)
}

func packageMatchesProcess(pkgLow, procName string) bool {
	if procName == "" || pkgLow == "" {
		return false
	}
	if procName == pkgLow || hasPackageNamePrefix(pkgLow, procName) {
		return true
	}
	aliases := map[string]string{
		"sshd":         "openssh",
		"postgres":     "postgresql",
		"mysqld":       "mysql",
		"mariadbd":     "mariadb",
		"mongod":       "mongodb",
		"apache2":      "apache",
		"httpd":        "apache",
		"redis-server": "redis",
	}
	if token, ok := aliases[procName]; ok && strings.Contains(pkgLow, token) {
		return true
	}
	return false
}

func hasPackageNamePrefix(pkgLow, procName string) bool {
	if len(procName) < 3 || len(pkgLow) <= len(procName) || !strings.HasPrefix(pkgLow, procName) {
		return false
	}
	next := pkgLow[len(procName)]
	return next == '-' || next == '_' || next == '.' || next == '+' || (next >= '0' && next <= '9')
}

func baseSeverityScore(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 70
	case "high":
		return 55
	case "medium":
		return 35
	case "low":
		return 15
	default:
		return 10
	}
}
