// Package compliance maps LASA control assessment results to five widely used
// security frameworks (CIS, NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, SOC 2
// Trust Services Criteria, and EU NIS2 Directive Art. 21).
//
// HONESTY INVARIANT: UNKNOWN and ERROR controls are NEVER counted as compliant
// or passing; conclusive and pass percentages are reported separately.
package compliance

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const SchemaVersion = "lasa.compliance/v1"

// FrameworkID identifies a supported compliance framework crosswalk.
type FrameworkID string

const (
	FrameworkCIS       FrameworkID = "cis"
	FrameworkNIST80053 FrameworkID = "nist-800-53"
	FrameworkISO27001  FrameworkID = "iso-27001"
	FrameworkSOC2      FrameworkID = "soc2"
	FrameworkNIS2      FrameworkID = "nis2"
)

// AllFrameworks returns the canonical ordered list of supported frameworks.
var AllFrameworks = []FrameworkID{
	FrameworkCIS,
	FrameworkNIST80053,
	FrameworkISO27001,
	FrameworkSOC2,
	FrameworkNIS2,
}

// Report is the machine-readable output of compliance.Evaluate.
type Report struct {
	Schema     string             `json:"schema"`
	ScanID     string             `json:"scan_id"`
	HostID     string             `json:"host_id"`
	OS         string             `json:"os"`
	Frameworks []FrameworkSummary `json:"frameworks"`
}

// FrameworkSummary summarizes control posture across one framework.
type FrameworkSummary struct {
	ID                      FrameworkID          `json:"id"`
	Name                    string               `json:"name"`
	Total                   int                  `json:"total"`
	Passed                  int                  `json:"passed"`
	Failed                  int                  `json:"failed"`
	Unknown                 int                  `json:"unknown"`
	NotApplicable           int                  `json:"not_applicable"`
	ConclusivePercent       float64              `json:"conclusive_percent"`
	PassPercentOfConclusive float64              `json:"pass_percent_of_conclusive"`
	Requirements            []RequirementSummary `json:"requirements"`
}

// RequirementSummary rolls up all LASA controls mapped to one requirement ID.
type RequirementSummary struct {
	RequirementID string   `json:"requirement_id"`
	Title         string   `json:"title"`
	Status        string   `json:"status"` // pass, fail, unknown, not_applicable
	Passed        int      `json:"passed"`
	Failed        int      `json:"failed"`
	Unknown       int      `json:"unknown"`
	NotApplicable int      `json:"not_applicable"`
	ControlIDs    []string `json:"control_ids"`
}

type mapping struct {
	reqID string
	title string
}

type domainCrosswalk map[FrameworkID]mapping

var frameworkNames = map[FrameworkID]string{
	FrameworkCIS:       "CIS Benchmarks (OS Hardening)",
	FrameworkNIST80053: "NIST SP 800-53 Rev. 5",
	FrameworkISO27001:  "ISO/IEC 27001:2022 Annex A",
	FrameworkSOC2:      "SOC 2 Trust Services Criteria",
	FrameworkNIS2:      "EU NIS2 Directive Art. 21",
}

// normalizeFamily collapses OS-prefixed LASA domains into canonical security families.
func normalizeFamily(d string) string {
	s := strings.ToLower(strings.TrimSpace(d))
	switch {
	case strings.Contains(s, "ssh"):
		return "ssh"
	case strings.Contains(s, "firewall") || strings.Contains(s, "network") || strings.Contains(s, "remote") || strings.Contains(s, "tls") || strings.Contains(s, "sharing"):
		return "network"
	case strings.Contains(s, "account") || strings.Contains(s, "auth") || strings.Contains(s, "sudo") || strings.Contains(s, "identity") || strings.Contains(s, "cred"):
		return "access"
	case strings.Contains(s, "log") || strings.Contains(s, "audit"):
		return "logging"
	case strings.Contains(s, "vuln") || strings.Contains(s, "pkg") || strings.Contains(s, "software") || strings.Contains(s, "patch"):
		return "vuln"
	case strings.Contains(s, "storage") || strings.Contains(s, "crypto") || strings.Contains(s, "cert") || strings.Contains(s, "disk"):
		return "crypto"
	case strings.Contains(s, "kernel") || strings.Contains(s, "platform") || strings.Contains(s, "boot") || strings.Contains(s, "gatekeeper") || strings.Contains(s, "defender") || strings.Contains(s, "hardening") || strings.Contains(s, "integrity"):
		return "integrity"
	case strings.Contains(s, "filesystem") || strings.Contains(s, "service") || strings.Contains(s, "persist") || strings.Contains(s, "startup") || strings.Contains(s, "container") || strings.Contains(s, "workload"):
		return "config"
	default:
		return "config"
	}
}

var crosswalks = map[string]domainCrosswalk{
	"access": {
		FrameworkCIS:       {"CIS-5", "Identity, Authentication & Access Control"},
		FrameworkNIST80053: {"AC-6", "Least Privilege & Access Control"},
		FrameworkISO27001:  {"A.5.15", "Access Control"},
		FrameworkSOC2:      {"CC6.1", "Logical Access Security"},
		FrameworkNIS2:      {"Art.21(2)(i)", "Access Control & Asset Management"},
	},
	"ssh": {
		FrameworkCIS:       {"CIS-5.2", "SSH Server Hardening"},
		FrameworkNIST80053: {"SC-8", "Transmission Confidentiality & Integrity"},
		FrameworkISO27001:  {"A.8.20", "Network Security"},
		FrameworkSOC2:      {"CC6.6", "Boundary Protection & Remote Access"},
		FrameworkNIS2:      {"Art.21(2)(h)", "Cryptography & Secure Remote Access"},
	},
	"network": {
		FrameworkCIS:       {"CIS-3", "Host Firewall & Network Configuration"},
		FrameworkNIST80053: {"SC-7", "Boundary Protection"},
		FrameworkISO27001:  {"A.8.22", "Segregation of Networks"},
		FrameworkSOC2:      {"CC6.6", "Logical Boundary & Network Controls"},
		FrameworkNIS2:      {"Art.21(2)(e)", "Network & Information System Security"},
	},
	"logging": {
		FrameworkCIS:       {"CIS-4", "Logging & Auditing"},
		FrameworkNIST80053: {"AU-2", "Event Logging & Audit Records"},
		FrameworkISO27001:  {"A.8.15", "Logging"},
		FrameworkSOC2:      {"CC7.2", "Anomaly & Security Event Monitoring"},
		FrameworkNIS2:      {"Art.21(2)(b)", "Incident Handling & Detection"},
	},
	"vuln": {
		FrameworkCIS:       {"CIS-7", "Patch & Vulnerability Management"},
		FrameworkNIST80053: {"SI-2", "Flaw Remediation"},
		FrameworkISO27001:  {"A.8.8", "Management of Technical Vulnerabilities"},
		FrameworkSOC2:      {"CC7.1", "Vulnerability Detection & Remediation"},
		FrameworkNIS2:      {"Art.21(2)(e)", "Vulnerability Handling & Disclosure"},
	},
	"crypto": {
		FrameworkCIS:       {"CIS-3.11", "Disk & Transport Encryption"},
		FrameworkNIST80053: {"SC-28", "Protection of Information at Rest"},
		FrameworkISO27001:  {"A.8.24", "Use of Cryptography"},
		FrameworkSOC2:      {"CC6.7", "Data Transmission & Encryption"},
		FrameworkNIS2:      {"Art.21(2)(h)", "Policies on Cryptography & Encryption"},
	},
	"integrity": {
		FrameworkCIS:       {"CIS-1", "OS Boot, Kernel & Binary Integrity"},
		FrameworkNIST80053: {"SI-7", "Software, Firmware & Information Integrity"},
		FrameworkISO27001:  {"A.8.9", "Configuration Management & Integrity"},
		FrameworkSOC2:      {"CC6.8", "Malware & Integrity Protection"},
		FrameworkNIS2:      {"Art.21(2)(a)", "Risk Analysis & System Security Policies"},
	},
	"config": {
		FrameworkCIS:       {"CIS-4.1", "Secure System Configuration"},
		FrameworkNIST80053: {"CM-6", "Configuration Settings"},
		FrameworkISO27001:  {"A.8.9", "Configuration Management"},
		FrameworkSOC2:      {"CC8.1", "Change & Configuration Management"},
		FrameworkNIS2:      {"Art.21(2)(a)", "System Hardening Baseline"},
	},
}

// Evaluate aggregates snapshot ControlResults into per-framework compliance summaries.
func Evaluate(s domain.Snapshot) Report {
	rep := Report{
		Schema:     SchemaVersion,
		ScanID:     s.ScanID,
		HostID:     s.Host.ID,
		OS:         s.Host.OS,
		Frameworks: make([]FrameworkSummary, 0, len(AllFrameworks)),
	}

	for _, fw := range AllFrameworks {
		sum := FrameworkSummary{
			ID:   fw,
			Name: frameworkNames[fw],
		}
		reqs := map[string]*RequirementSummary{}
		for _, cr := range s.ControlResults {
			fam := normalizeFamily(cr.Domain)
			m := crosswalks[fam][fw]
			rs, ok := reqs[m.reqID]
			if !ok {
				rs = &RequirementSummary{RequirementID: m.reqID, Title: m.title}
				reqs[m.reqID] = rs
			}
			rs.ControlIDs = append(rs.ControlIDs, cr.ID)
			sum.Total++
			switch cr.Status {
			case domain.ControlPass:
				sum.Passed++
				rs.Passed++
			case domain.ControlFail:
				sum.Failed++
				rs.Failed++
			case domain.ControlNotApplicable:
				sum.NotApplicable++
				rs.NotApplicable++
			default:
				sum.Unknown++
				rs.Unknown++
			}
		}

		applicable := sum.Total - sum.NotApplicable
		conclusive := sum.Passed + sum.Failed
		if applicable > 0 {
			sum.ConclusivePercent = round1(100.0 * float64(conclusive) / float64(applicable))
		}
		if conclusive > 0 {
			sum.PassPercentOfConclusive = round1(100.0 * float64(sum.Passed) / float64(conclusive))
		}

		keys := make([]string, 0, len(reqs))
		for k := range reqs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rs := reqs[k]
			sort.Strings(rs.ControlIDs)
			switch {
			case rs.Failed > 0:
				rs.Status = "fail"
			case rs.Unknown > 0:
				rs.Status = "unknown"
			case rs.Passed > 0:
				rs.Status = "pass"
			default:
				rs.Status = "not_applicable"
			}
			sum.Requirements = append(sum.Requirements, *rs)
		}
		rep.Frameworks = append(rep.Frameworks, sum)
	}
	return rep
}

// RenderJSON encodes a compliance Report deterministically.
func RenderJSON(r Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderText produces a concise plain-text compliance summary.
func RenderText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "LASA Compliance Crosswalk (%s)\n", r.Schema)
	fmt.Fprintf(&b, "Host: %s (%s) · Scan: %s\n\n", r.HostID, r.OS, r.ScanID)
	for _, fw := range r.Frameworks {
		fmt.Fprintf(&b, "%s [%s]\n", fw.Name, fw.ID)
		fmt.Fprintf(&b, "  PASS=%d  FAIL=%d  UNKNOWN=%d  N/A=%d  Conclusive=%.1f%%  PassOfConclusive=%.1f%%\n",
			fw.Passed, fw.Failed, fw.Unknown, fw.NotApplicable, fw.ConclusivePercent, fw.PassPercentOfConclusive)
		for _, req := range fw.Requirements {
			fmt.Fprintf(&b, "    %-14s %-14s %s (pass=%d fail=%d unknown=%d na=%d)\n",
				req.RequirementID, req.Status, req.Title, req.Passed, req.Failed, req.Unknown, req.NotApplicable)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
