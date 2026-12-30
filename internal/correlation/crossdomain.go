package correlation

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/scoring"
)

// EvaluateCrossDomain synthesizes multi-domain risk correlations across
// network listeners, host firewall state, MAC confinement, and service
// execution integrity without duplicating existing single-rule findings.
func EvaluateCrossDomain(s *domain.Snapshot) {
	obs := make(map[string]domain.Observation, len(s.Observations))
	for _, o := range s.Observations {
		if prev, ok := obs[o.Key]; !ok || (prev.State != domain.Observed && o.State == domain.Observed) {
			obs[o.Key] = o
		}
	}

	existing := map[string]bool{}
	for _, f := range s.Findings {
		existing[f.ID] = true
	}

	// Find non-loopback listening sockets and their owning processes.
	procByID := make(map[string]domain.Process, len(s.Processes))
	for _, p := range s.Processes {
		procByID[p.ID] = p
	}
	var exposedProcs []domain.Process
	seenProc := map[string]bool{}
	for _, sock := range s.Sockets {
		st := strings.ToLower(strings.TrimSpace(sock.State))
		if st != "listening" && st != "listen" && st != "0a" && st != "bound" {
			continue
		}
		if domain.IsLoopbackAddr(sock.Address) {
			continue
		}
		for _, owner := range sock.Owners {
			if p, ok := procByID[owner]; ok && !seenProc[p.ID] {
				seenProc[p.ID] = true
				exposedProcs = append(exposedProcs, p)
			}
		}
	}

	// Cross-domain 1: Non-loopback listening service either without an active live firewall
	// OR explicitly allowed by observed local firewall rules.
	fwObs, hasFW := obs["firewall.active"]
	fwVal := strings.TrimSpace(fwObs.Value)
	fwInactive := hasFW && fwObs.State == domain.Observed && (strings.EqualFold(fwVal, "false") || fwVal == "0")
	allowedObs, hasAllowed := obs["firewall.listeners_allowed_count"]
	allowedCount := 0
	if hasAllowed && allowedObs.State == domain.Observed {
		allowedCount, _ = strconv.Atoi(allowedObs.Value)
	}
	if (fwInactive || allowedCount > 0) && len(exposedProcs) > 0 {
		names := make([]string, 0, len(exposedProcs))
		entities := []string{s.Host.ID}
		evID := fwObs.ID
		edgeType := "unfirewalled_listener"
		title := "Non-loopback network listeners active without host firewall protection"
		condStep := "Network client reaches non-loopback listener with no active local host firewall filtering"
		if !fwInactive && allowedCount > 0 {
			evID = allowedObs.ID
			edgeType = "firewall_allowed_listener"
			title = "Non-loopback network listeners broadly permitted by local firewall policy"
			condStep = "Network client reaches non-loopback listener through an observed local firewall allow policy"
		}
		for _, p := range exposedProcs {
			names = append(names, fmt.Sprintf("%s(pid=%d)", p.Name, p.PID))
			entities = append(entities, p.ID)
		}
		var desc string
		if fwInactive {
			desc = fmt.Sprintf("Detected %d non-loopback listening process(es) (%s) while no active Linux host firewall was observed in the running kernel.", len(exposedProcs), strings.Join(names, ", "))
		} else {
			detail := ""
			if d, ok := obs["firewall.listeners_allowed_detail"]; ok && d.Value != "" {
				detail = " (" + d.Value + ")"
			}
			desc = fmt.Sprintf("Detected %d non-loopback listening socket(s) broadly permitted by observed local firewall rules across %d process(es) (%s)%s.", allowedCount, len(exposedProcs), strings.Join(names, ", "), detail)
		}
		id := domain.Hash("lasa.finding/v1", s.Host.ID, "LASA-XDOM-001", "1", "host:unfirewalled-listeners")
		if !existing[id] {
			for _, p := range exposedProcs {
				s.Graph.Edges = append(s.Graph.Edges, domain.Edge{
					From:     s.Host.ID,
					To:       p.ID,
					Type:     edgeType,
					Evidence: []string{evID},
				})
			}
			score, factors := scoring.Score("high", domain.Potential, false)
			s.Findings = append(s.Findings, domain.Finding{
				ID:            id,
				RuleID:        "LASA-XDOM-001",
				RuleVersion:   "1",
				Title:         title,
				Description:   desc,
				Subject:       s.Host.ID,
				Subjects:      entities,
				StableSubject: "host:unfirewalled-listeners",
				Severity:      "high",
				Confidence:    "high",
				Exposure:      domain.Potential,
				Evidence:      []string{evID},
				Prerequisites: []string{"Upstream firewall, routing, or security group permits inbound traffic to the listening port."},
				Warnings:      []string{"Conditional cross-domain scenario: local firewall state does not confirm external Internet reachability."},
				Remediation:   "Enforce a default-deny host firewall policy for both IPv4 and IPv6 and restrict exposed listeners by interface, source subnet, or loopback binding.",
				Priority:      score,
				ScoreVersion:  scoring.Version,
				Factors:       factors,
				Path: domain.AttackPath{
					ID:              domain.Hash(id, "path"),
					Entities:        entities,
					Evidence:        []string{evID},
					EntryConditions: []string{"Inbound network path reaches host interface"},
					ConditionalStep: condStep,
					PotentialImpact: "Direct exposure of local services across attached networks",
				},
			})
			existing[id] = true
		}
	}

	// Cross-domain 2: Exposed listening service running unconfined under MAC AND with unpatched high/critical CVEs.
	if macObs, ok := obs["mac.unconfined_listeners"]; ok && macObs.State == domain.Observed {
		if n, err := strconv.Atoi(macObs.Value); err == nil && n > 0 && len(s.Vulnerabilities) > 0 {
			critHigh := 0
			for _, v := range s.Vulnerabilities {
				sev := strings.ToLower(strings.TrimSpace(v.Severity))
				if sev == "critical" || sev == "high" {
					critHigh++
				}
			}
			if critHigh > 0 {
				id := domain.Hash("lasa.finding/v1", s.Host.ID, "LASA-XDOM-002", "1", "host:unconfined-vulnerable")
				if !existing[id] {
					score, factors := scoring.Score("high", domain.Potential, false)
					s.Findings = append(s.Findings, domain.Finding{
						ID:            id,
						RuleID:        "LASA-XDOM-002",
						RuleVersion:   "1",
						Title:         "Unconfined network listeners coexist with unpatched high/critical package CVEs",
						Description:   fmt.Sprintf("Observed %d MAC-unconfined network listener(s) alongside %d known critical/high installed package vulnerability(ies).", n, critHigh),
						Subject:       s.Host.ID,
						Subjects:      []string{s.Host.ID},
						StableSubject: "host:unconfined-vulnerable",
						Severity:      "high",
						Confidence:    "medium",
						Exposure:      domain.Potential,
						Evidence:      []string{macObs.ID},
						Prerequisites: []string{"Vulnerable package is exercised by an exposed service or reachable locally."},
						Warnings:      []string{"Conditional cross-domain correlation: package reachability from the listening daemon requires verification."},
						Remediation:   "Patch affected packages via your native package manager and confine exposed services with AppArmor or SELinux profiles.",
						Priority:      score,
						ScoreVersion:  scoring.Version,
						Factors:       factors,
						Path: domain.AttackPath{
							ID:              domain.Hash(id, "path"),
							Entities:        []string{s.Host.ID},
							Evidence:        []string{macObs.ID},
							ConditionalStep: "Exploitation of an unpatched library or daemon without MAC confinement",
							PotentialImpact: "Broad discretionary host access after service compromise",
						},
					})
					existing[id] = true
				}
			}
		}
	}

	evaluateSecondOrderIntelligence(s, obs, existing)
}
