package vuln

import (
	"fmt"
	"strings"
	"time"
)

// msrcCVRFValue represents a CVRF v3.0 {"Value": "..."} text node.
type msrcCVRFValue struct {
	Value string `json:"Value"`
}

type msrcCVRFTracking struct {
	Identification struct {
		ID msrcCVRFValue `json:"ID"`
	} `json:"Identification"`
	CurrentReleaseDate string `json:"CurrentReleaseDate"`
}

type msrcCVRFBranch struct {
	Type     int              `json:"Type"`
	Name     string           `json:"Name"`
	Items    []msrcCVRFBranch `json:"Items"`
	Products []struct {
		ProductID string `json:"ProductID"`
		Value     string `json:"Value"`
	} `json:"FullProductName"`
}

type msrcCVRFProdTree struct {
	Branches        []msrcCVRFBranch `json:"Branch"`
	FullProductName []struct {
		ProductID string `json:"ProductID"`
		Value     string `json:"Value"`
	} `json:"FullProductName"`
}

type msrcCVRFVuln struct {
	CVE          string        `json:"CVE"`
	Title        msrcCVRFValue `json:"Title"`
	Remediations []struct {
		Type         int           `json:"Type"` // 2 = Vendor Fix
		Description  msrcCVRFValue `json:"Description"`
		URL          string        `json:"URL"`
		FixedBuild   string        `json:"FixedBuild"`
		Supercedence string        `json:"Supercedence"` // MSRC CVRF v3.0 spelling
		Supersedes   string        `json:"Supersedes"`
		ProductID    []string      `json:"ProductID"`
	} `json:"Remediations"`
	Threats []struct {
		Type        int           `json:"Type"` // 1 = Exploit Status, 3 = Severity
		Description msrcCVRFValue `json:"Description"`
		ProductID   []string      `json:"ProductID"`
	} `json:"Threats"`
	CVSSScoreSets []struct {
		BaseScore float64  `json:"BaseScore"`
		ProductID []string `json:"ProductID"`
	} `json:"CVSSScoreSets"`
}

const maxCVRFBranchDepth = 16

// parseMSRCCVRF parses Microsoft's live MSRC CVRF v3.0 JSON schema
// (https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{id}) into a normalized
// WindowsAdvisoryDB. Missing or unparseable vendor fixes are counted in
// db.InvalidRecords rather than silently treated as patched.
func parseMSRCCVRF(db *WindowsAdvisoryDB, tracking *msrcCVRFTracking, tree *msrcCVRFProdTree, vulns []msrcCVRFVuln) error {
	if tracking == nil || strings.TrimSpace(tracking.Identification.ID.Value) == "" {
		return fmt.Errorf("MSRC CVRF document missing DocumentTracking.Identification.ID.Value")
	}
	if db.Source == "" || db.Source == "msrc-csaf" {
		db.Source = "msrc-cvrf-v3"
	}
	if db.UpdatedAt.IsZero() && strings.TrimSpace(tracking.CurrentReleaseDate) != "" {
		if ts, err := parseCVRFTime(tracking.CurrentReleaseDate); err == nil {
			db.UpdatedAt = ts
		}
	}
	if len(vulns) > MaxMSRCAdvisoryEntries {
		return fmt.Errorf("MSRC CVRF vulnerability count %d exceeds %d entry cap", len(vulns), MaxMSRCAdvisoryEntries)
	}

	prodNames := map[string]string{}
	if tree != nil {
		var walk func(brs []msrcCVRFBranch, depth int)
		walk = func(brs []msrcCVRFBranch, depth int) {
			if depth > maxCVRFBranchDepth {
				return
			}
			for _, b := range brs {
				for _, fp := range b.Products {
					if fp.ProductID != "" && fp.Value != "" {
						prodNames[fp.ProductID] = fp.Value
					}
				}
				if len(b.Items) > 0 {
					walk(b.Items, depth+1)
				}
			}
		}
		walk(tree.Branches, 0)
		for _, fp := range tree.FullProductName {
			if fp.ProductID != "" && fp.Value != "" {
				prodNames[fp.ProductID] = fp.Value
			}
		}
	}

	for _, v := range vulns {
		cve := strings.ToUpper(strings.TrimSpace(v.CVE))
		if cve == "" {
			db.InvalidRecords++
			continue
		}

		exploited := false
		sevByProd := map[string]string{}
		defaultSev := ""
		for _, th := range v.Threats {
			desc := strings.TrimSpace(th.Description.Value)
			switch th.Type {
			case 1:
				if isCVRFExploited(desc) {
					exploited = true
				}
			case 3:
				s := normalizeVendorSeverity(desc)
				if s == "" {
					continue
				}
				if len(th.ProductID) == 0 && cvrfSeverityRank(s) > cvrfSeverityRank(defaultSev) {
					defaultSev = s
				}
				for _, pid := range th.ProductID {
					if cvrfSeverityRank(s) > cvrfSeverityRank(sevByProd[pid]) {
						sevByProd[pid] = s
					}
				}
			}
		}

		// Fall back to CVSS BaseScore when no explicit severity threat exists.
		cvssByProd := map[string]string{}
		for _, sc := range v.CVSSScoreSets {
			s := cvssBaseToSeverity(sc.BaseScore)
			if s == "" {
				continue
			}
			if cvrfSeverityRank(s) > cvrfSeverityRank(defaultSev) {
				defaultSev = s
			}
			for _, pid := range sc.ProductID {
				if cvrfSeverityRank(s) > cvrfSeverityRank(cvssByProd[pid]) {
					cvssByProd[pid] = s
				}
			}
		}

		emitted := 0
		for _, rem := range v.Remediations {
			// CVRF Remediation Type 2 == Vendor Fix (ignore workarounds, mitigations, none-available).
			if rem.Type != 0 && rem.Type != 2 {
				continue
			}
			kb := normalizeCVRFKB(rem.Description.Value)
			if kb == "" {
				kb = extractKBFromText(rem.URL)
			}
			supRaw := strings.TrimSpace(rem.Supercedence)
			if supRaw == "" {
				supRaw = strings.TrimSpace(rem.Supersedes)
			}
			var supersedes []string
			if supRaw != "" {
				for _, tok := range strings.FieldsFunc(supRaw, func(r rune) bool {
					return r == ',' || r == ';' || r == ' '
				}) {
					if skb := normalizeCVRFKB(tok); skb != "" {
						supersedes = append(supersedes, skb)
					}
				}
			}
			if kb != "" && len(supersedes) > 0 {
				mergeKBSupersedence(db.KBSupersedence, kb, supersedes)
			}

			pids := rem.ProductID
			if len(pids) == 0 {
				pids = []string{""}
			}
			for _, pid := range pids {
				if len(db.Advisories) >= MaxMSRCAdvisoryEntries {
					return fmt.Errorf("MSRC CVRF expanded advisory count exceeds %d entry cap", MaxMSRCAdvisoryEntries)
				}
				pname := prodNames[pid]
				product, arch, channel := inferWindowsProductMeta(pname, "")
				sev := sevByProd[pid]
				if sev == "" {
					sev = cvssByProd[pid]
				}
				if sev == "" {
					sev = defaultSev
				}
				if sev == "" {
					sev = "medium"
				}
				adv := WindowsAdvisory{
					ID:             cve,
					CVE:            cve,
					Title:          strings.TrimSpace(v.Title.Value),
					Product:        product,
					ProductName:    pname,
					Arch:           arch,
					Channel:        channel,
					FixedBuild:     strings.TrimSpace(rem.FixedBuild),
					Severity:       sev,
					Exploited:      exploited,
					Summary:        strings.TrimSpace(v.Title.Value),
					AdvisorySource: db.Source,
				}
				if kb != "" {
					adv.FixedKBs = []string{kb}
				}
				if rem.URL != "" {
					adv.References = []string{rem.URL}
				}
				if norm, ok := normalizeWindowsAdvisory(adv, db.Source, db.KBSupersedence); ok {
					db.Advisories = append(db.Advisories, norm)
					emitted++
				} else {
					db.InvalidRecords++
				}
			}
		}
		if emitted == 0 {
			db.InvalidRecords++
		}
	}
	return nil
}

func normalizeCVRFKB(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if kb := NormalizeKB(s); kb != "" {
		return kb
	}
	return extractKBFromText(s)
}

func parseCVRFTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized CVRF timestamp %q", raw)
}

func cvssBaseToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return ""
	}
}

func isCVRFExploited(desc string) bool {
	for _, field := range strings.Split(desc, ";") {
		k, v, ok := strings.Cut(field, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "exploited") && strings.EqualFold(strings.TrimSpace(v), "yes") {
			return true
		}
	}
	return false
}

func cvrfSeverityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
