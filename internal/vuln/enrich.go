package vuln

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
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
	Vulnerability    domain.Vulnerability `json:"vulnerability"`
	ContextScore     int                  `json:"context_score"` // 0..100
	RunningProcess   bool                 `json:"running_process"`
	NetworkListener  bool                 `json:"network_listener"`
	PrivilegedProc   bool                 `json:"privileged_process"`
	KnownExploited   bool                 `json:"known_exploited"`
	EPSSScore        float64              `json:"epss_score,omitempty"`
	ContextReasons   []string             `json:"context_reasons"`
}

// PrioritizeWithContext enriches matched distribution vulnerabilities with
// actual local execution state (running processes, listening sockets, root
// privileges) and optional offline KEV/EPSS feeds without fabricating reachability.
func PrioritizeWithContext(snap *domain.Snapshot, intel *ThreatIntelCatalog) []PrioritizedVulnerability {
	if snap == nil || len(snap.Vulnerabilities) == 0 {
		return nil
	}

	// Build map of active process base names and listening process IDs
	listeningOwners := map[string]bool{}
	for _, s := range snap.Sockets {
		if strings.EqualFold(s.State, "LISTEN") || s.State == "0A" {
			for _, ow := range s.Owners {
				listeningOwners[ow] = true
			}
		}
	}

	type procActivity struct {
		running    bool
		listening  bool
		privileged bool
	}
	byName := map[string]procActivity{}
	for _, p := range snap.Processes {
		keys := []string{strings.ToLower(p.Name)}
		if p.Executable != "" {
			keys = append(keys, strings.ToLower(filepath.Base(p.Executable)))
		}
		isList := listeningOwners[p.ID]
		isPriv := p.Identity.UID[1] == 0 || p.Capabilities["eff"] != 0
		for _, k := range keys {
			if k == "" {
				continue
			}
			cur := byName[k]
			cur.running = true
			cur.listening = cur.listening || isList
			cur.privileged = cur.privileged || isPriv
			byName[k] = cur
		}
	}

	out := make([]PrioritizedVulnerability, 0, len(snap.Vulnerabilities))
	for _, v := range snap.Vulnerabilities {
		pv := PrioritizedVulnerability{
			Vulnerability: v,
			ContextScore:  baseSeverityScore(v.Severity),
		}
		pv.ContextReasons = append(pv.ContextReasons, fmt.Sprintf("advisory_severity=%s", v.Severity))

		// Match package name or canonical daemon token against active processes
		pkgLow := strings.ToLower(v.Package)
		for procName, act := range byName {
			if procName == pkgLow || strings.HasPrefix(pkgLow, procName) || (procName == "sshd" && strings.Contains(pkgLow, "openssh")) {
				pv.RunningProcess = pv.RunningProcess || act.running
				pv.NetworkListener = pv.NetworkListener || act.listening
				pv.PrivilegedProc = pv.PrivilegedProc || act.privileged
			}
		}

		if pv.RunningProcess {
			pv.ContextScore += 10
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_running")
		}
		if pv.NetworkListener {
			pv.ContextScore += 15
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_has_listener")
		}
		if pv.PrivilegedProc {
			pv.ContextScore += 10
			pv.ContextReasons = append(pv.ContextReasons, "matching_process_privileged")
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
		out = append(out, pv)
	}
	return out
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
