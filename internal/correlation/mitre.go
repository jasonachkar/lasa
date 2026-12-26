package correlation

import "strings"

// IndicatorClass distinguishes defensive observations from verified weaknesses
// or incident evidence. LASA is not an EDR and never claims attribution.
type IndicatorClass string

const (
	IndicatorObservedAnomaly     IndicatorClass = "observed_anomaly"
	IndicatorVerifiedWeakness    IndicatorClass = "verified_weakness"
	IndicatorPotentialCompromise IndicatorClass = "potential_compromise_indicator"
	IndicatorConfirmedIncident   IndicatorClass = "confirmed_incident_evidence"
	IndicatorUnknown             IndicatorClass = "unknown"
)

// MitreContext provides defensive MITRE ATT&CK tactic and MITRE D3FEND
// countermeasure context. It does NOT assert that an attack occurred.
type MitreContext struct {
	AttackTactics []string       `json:"attack_tactics,omitempty"`
	D3FENDIDs     []string       `json:"d3fend_ids,omitempty"`
	Indicator     IndicatorClass `json:"indicator_class"`
	Note          string         `json:"note"`
}

const defensiveNote = "Defensive mapping for coverage and prioritization only; does not prove adversarial activity."

// MapRuleToMitre maps a LASA control/rule ID or domain to defensive ATT&CK
// tactic and D3FEND countermeasure identifiers.
func MapRuleToMitre(ruleOrControlID, domain string) MitreContext {
	id := strings.ToUpper(ruleOrControlID)
	d := strings.ToLower(domain)
	switch {
	case strings.Contains(id, "PERS") || strings.Contains(d, "launch") || strings.Contains(d, "persistence") || strings.Contains(d, "cron") || strings.Contains(d, "systemd"):
		return MitreContext{
			AttackTactics: []string{"TA0003"}, // Persistence
			D3FENDIDs:     []string{"D3-SB", "D3-FH"},
			Indicator:     IndicatorPotentialCompromise,
			Note:          defensiveNote,
		}
	case strings.Contains(id, "SUDO") || strings.Contains(id, "PRIV") || strings.Contains(d, "privilege") || strings.Contains(d, "accounts"):
		return MitreContext{
			AttackTactics: []string{"TA0004"}, // Privilege Escalation
			D3FENDIDs:     []string{"D3-LAM", "D3-PR"},
			Indicator:     IndicatorVerifiedWeakness,
			Note:          defensiveNote,
		}
	case strings.Contains(id, "LOG") || strings.Contains(id, "AUD") || strings.Contains(id, "DEF") || strings.Contains(d, "logging") || strings.Contains(d, "defender"):
		return MitreContext{
			AttackTactics: []string{"TA0005"}, // Defense Evasion
			D3FENDIDs:     []string{"D3-SCA", "D3-SYSM"},
			Indicator:     IndicatorObservedAnomaly,
			Note:          defensiveNote,
		}
	case strings.Contains(id, "TRUST") || strings.Contains(id, "SSH") || strings.Contains(id, "RDP") || strings.Contains(id, "WINRM") || strings.Contains(id, "SMB") || strings.Contains(d, "sharing") || strings.Contains(d, "remote") || strings.Contains(d, "cross-host-trust"):
		return MitreContext{
			AttackTactics: []string{"TA0008"}, // Lateral Movement
			D3FENDIDs:     []string{"D3-NI", "D3-MFA"},
			Indicator:     IndicatorVerifiedWeakness,
			Note:          defensiveNote,
		}
	case strings.Contains(id, "FW") || strings.Contains(id, "NET") || strings.Contains(d, "firewall") || strings.Contains(d, "segmentation"):
		return MitreContext{
			AttackTactics: []string{"TA0001", "TA0007"}, // Initial Access, Discovery
			D3FENDIDs:     []string{"D3-NF", "D3-NI"},
			Indicator:     IndicatorVerifiedWeakness,
			Note:          defensiveNote,
		}
	case strings.Contains(id, "CRED") || strings.Contains(id, "AUTH") || strings.Contains(d, "auth") || strings.Contains(d, "identity"):
		return MitreContext{
			AttackTactics: []string{"TA0006"}, // Credential Access
			D3FENDIDs:     []string{"D3-CH", "D3-MFA"},
			Indicator:     IndicatorVerifiedWeakness,
			Note:          defensiveNote,
		}
	case strings.Contains(id, "RANS") || strings.Contains(id, "NAS") || strings.Contains(d, "storage") || strings.Contains(d, "ransomware"):
		return MitreContext{
			AttackTactics: []string{"TA0040"}, // Impact
			D3FENDIDs:     []string{"D3-DE", "D3-RB"},
			Indicator:     IndicatorVerifiedWeakness,
			Note:          defensiveNote,
		}
	default:
		return MitreContext{
			Indicator: IndicatorVerifiedWeakness,
			Note:      defensiveNote,
		}
	}
}
