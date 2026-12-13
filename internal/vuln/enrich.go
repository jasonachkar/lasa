package vuln

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Explicit runtime vulnerability classification states (Section 41).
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
	KEV  map[string]bool    // CVE ID -> known exploited
	EPSS map[string]float64 // CVE ID -> EPSS probability [0.0, 1.0]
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
// context, listener exposure, privilege/confinement context, stale-binary
// restart detection, and optional offline KEV/EPSS feeds.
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
// actual local execution state (running processes, listening sockets, root
// privileges, confinement, firewall, deleted binaries) and optional offline
// KEV/EPSS feeds without fabricating reachability.
func PrioritizeWithContext(snap *domain.Snapshot, intel *ThreatIntelCatalog) []PrioritizedVulnerability {
	if snap == nil || len(snap.Vulnerabilities) == 0 {
		return nil
	}

	// Build map of listening sockets by owning process ID.
	listeningByOwner := map[string][]string{}
	nonLoopbackByOwner := map[string][]string{}
	for _, s := range snap.Sockets {
		st := strings.ToLower(s.State)
		if st != "listen" && st != "listening" && st != "0a" && st != "bound" {
			continue
		}
		ep := fmt.Sprintf("%s:%s:%d", s.Protocol, s.Address, s.Port)
		isLoop := s.Address == "127.0.0.1" || s.Address == "::1" || strings.HasPrefix(s.Address, "127.")
		for _, ow := range s.Owners {
			listeningByOwner[ow] = append(listeningByOwner[ow], ep)
			if !isLoop {
				nonLoopbackByOwner[ow] = append(nonLoopbackByOwner[ow], ep)
			}
		}
	}

	// Check whether process inventory was actually collected (e.g. live host vs offline rootfs).
	procObserved := len(snap.Processes) > 0
	fwActive := false
	hasDeletedBins := false
	for _, o := range snap.Observations {
		if o.Key == "firewall.active" && o.State == domain.Observed && (o.Value == "true" || o.Value == "1") {
			fwActive = true
		}
		if (o.Key == "proc.deleted_executables_count" || o.Key == "proc.deleted_mapped_libs_count") && o.State == domain.Observed && o.Value != "0" && o.Value != "" {
			hasDeletedBins = true
		}
	}

	type procActivity struct {
		running      bool
		listening    bool
		nonLoopback  bool
		privileged   bool
		confined     bool
		staleDeleted bool
		procNames    map[string]bool
		listeners    map[string]bool
	}
	byName := map[string]*procActivity{}
	for _, p := range snap.Processes {
		keys := []string{strings.ToLower(p.Name)}
		if p.Executable != "" {
			keys = append(keys, strings.ToLower(filepath.Base(p.Executable)))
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
			act.confined = act.confined || isConf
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
			ContextScore:  baseSeverityScore(v.Severity),
		}
		pv.ContextReasons = append(pv.ContextReasons, fmt.Sprintf("advisory_severity=%s", v.Severity))

		pkgLow := strings.ToLower(v.Package)
		procSet := map[string]bool{}
		listenerSet := map[string]bool{}
		anyConfined := false
		anyNonLoop := false
		anyStale := false
		for procName, act := range byName {
			if packageMatchesProcess(pkgLow, procName) {
				pv.RunningProcess = pv.RunningProcess || act.running
				pv.NetworkListener = pv.NetworkListener || act.listening
				anyNonLoop = anyNonLoop || act.nonLoopback
				pv.PrivilegedProc = pv.PrivilegedProc || act.privileged
				anyConfined = anyConfined || act.confined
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

		switch {
		case !procObserved:
			pv.RuntimeState = RuntimeExposureUnknown
			pv.ContextReasons = append(pv.ContextReasons, "process_inventory_unavailable")
		case anyStale:
			pv.RuntimeState = RuntimeFixInstalledStale
			pv.RestartRequired = true
			pv.ContextReasons = append(pv.ContextReasons, "process_running_deleted_binary")
		case anyNonLoop:
			pv.RuntimeState = RuntimePotentiallyExposed
		case pv.RunningProcess:
			pv.RuntimeState = RuntimeObservedRunning
			if hasDeletedBins {
				pv.RestartRequired = true
			}
		default:
			pv.RuntimeState = RuntimeInstalled
		}

		if pv.RunningProcess {
			pv.ContextScore += 10
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_running")
		}
		if pv.NetworkListener {
			pv.ContextScore += 15
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_has_listener")
			if fwActive {
				pv.ContextReasons = append(pv.ContextReasons, "host_firewall_active_compensating")
			}
		}
		if pv.PrivilegedProc {
			pv.ContextScore += 10
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_privileged")
		}
		if anyConfined {
			pv.Vulnerability.Confinement = "seccomp_present"
			pv.ContextScore -= 5
			pv.ContextReasons = append(pv.ContextReasons, "seccomp_confinement_observed")
		} else if pv.RunningProcess {
			pv.Vulnerability.Confinement = "unconfined_or_unknown"
		}
		if v.FixedVersion != "" {
			pv.ContextReasons = append(pv.ContextReasons, "vendor_fix_available="+v.FixedVersion)
		}
		if intel != nil {
			if intel.KEV[v.ID] {
				pv.KnownExploited = true
				pv.ContextScore += 20
				pv.ContextReasons = append(pv.ContextReasons, "cisa_kev_listed")
			}
			if epss, ok := intel.EPSS[v.ID]; ok && epss > 0 {
				pv.EPSSScore = epss
				if epss >= 0.5 {
					pv.ContextScore += 10
					pv.ContextReasons = append(pv.ContextReasons, fmt.Sprintf("epss=%.2f(high)", epss))
				}
			}
		}
		if pv.ContextScore > 100 {
			pv.ContextScore = 100
		}
		if pv.ContextScore < 0 {
			pv.ContextScore = 0
		}
		out = append(out, pv)
	}
	return out
}

func packageMatchesProcess(pkgLow, procName string) bool {
	if procName == "" || pkgLow == "" {
		return false
	}
	if procName == pkgLow || strings.HasPrefix(pkgLow, procName) {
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
