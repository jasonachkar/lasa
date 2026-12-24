package report

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/jasonachkar/lasa/internal/domain"
)

// renderAssessmentPanels renders the strict baseline verdict, detected
// environment/WSL limitations, per-domain security posture summary, failed or
// unknown mandatory controls, and offline package vulnerability status.
// Returns nil when the snapshot predates control assessment (preserving full
// compatibility with v0.3/v0.4 golden snapshots).
func (t uiTheme) renderAssessmentPanels(s domain.Snapshot) []string {
	if s.Assessment == nil && s.Platform == nil && s.VulnDB == nil {
		return nil
	}
	var out []string
	innerW := max(24, t.width-4)
	if t.plain {
		innerW = t.width
	}

	// 1. Security Baseline Verdict & Environment Panel
	if s.Assessment != nil || s.Platform != nil {
		var pairs []kvPair
		var badge string
		border := t.border
		if s.Assessment != nil {
			a := s.Assessment
			badge = string(a.Verdict)
			switch a.Verdict {
			case domain.VerdictPass:
				border = t.passFg
			case domain.VerdictFail:
				border = t.failFg
			default:
				border = t.warnFg
			}
			baseLabel := Safe(a.Baseline)
			if a.AutoDetected {
				baseLabel += " (auto-detected)"
			}
			pairs = append(pairs,
				kvPair{Label: "Verdict", Value: fmt.Sprintf("%s - %s", a.Verdict, Safe(a.VerdictReason))},
				kvPair{Label: "Baseline", Value: baseLabel},
				kvPair{Label: "Controls", Value: fmt.Sprintf("%d pass · %d fail · %d unknown · %d n/a (%d mandatory)",
					a.Passed, a.Failed, a.Unknown+a.Errors+a.NotAssessed, a.NotApplicable, a.MandatoryControls)},
			)
		}
		if s.Platform != nil {
			p := s.Platform
			envText := Safe(p.Environment)
			if p.DistroID != "" {
				envText += fmt.Sprintf(" (%s %s · %s)", Safe(p.DistroID), Safe(p.DistroVersion), Safe(p.PackageManager))
			}
			pairs = append(pairs, kvPair{Label: "Environment", Value: envText})
			if len(p.Limitations) > 0 {
				pairs = append(pairs, kvPair{Label: "Scope limits", Value: Safe(strings.Join(p.Limitations, " "))})
			}
		}
		out = append(out, t.renderPanel("Security Baseline Verdict", badge, t.renderKVList(pairs, innerW), t.width, border))
	}

	// 2. Security Posture by Domain Table
	if s.Assessment != nil && len(s.Assessment.DomainSummary) > 0 {
		cols := []tableColumn{
			{Header: "DOMAIN", MinWidth: 10, Weight: 2, Priority: 0},
			{Header: "PASS", MinWidth: 4, Weight: 0, Align: lipgloss.Right, Priority: 0},
			{Header: "FAIL", MinWidth: 4, Weight: 0, Align: lipgloss.Right, Priority: 0},
			{Header: "UNK", MinWidth: 4, Weight: 0, Align: lipgloss.Right, Priority: 1},
			{Header: "N/A", MinWidth: 4, Weight: 0, Align: lipgloss.Right, Priority: 2},
			{Header: "POSTURE", MinWidth: 10, Weight: 2, Priority: 1},
		}
		rows := make([]tableRow, 0, len(s.Assessment.DomainSummary))
		for _, ds := range s.Assessment.DomainSummary {
			unk := ds.Unknown + ds.Errors + ds.NotAssessed
			posture := "PASS"
			postureStyled := t.styled(t.passFg, true, "PASS")
			switch {
			case ds.Failed > 0:
				posture = "FAIL"
				postureStyled = t.styled(t.failFg, true, "FAIL")
			case unk > 0:
				posture = "INCONCLUSIVE"
				postureStyled = t.styled(t.warnFg, true, "INCONCLUSIVE")
			case ds.Passed == 0 && ds.NotApplicable > 0:
				posture = "N/A"
				postureStyled = t.styled(t.muted, false, "N/A")
			}
			plain := []string{
				Safe(ds.Domain),
				fmt.Sprintf("%d", ds.Passed),
				fmt.Sprintf("%d", ds.Failed),
				fmt.Sprintf("%d", unk),
				fmt.Sprintf("%d", ds.NotApplicable),
				posture,
			}
			styled := []string{"", "", "", "", "", postureStyled}
			rows = append(rows, tableRow{Plain: plain, Styled: styled})
		}
		tbl := t.renderTable(cols, rows, innerW)
		out = append(out, t.renderPanel("Security Posture by Domain", fmt.Sprintf("%d domains", len(rows)), tbl, t.width, t.border))
	}

	// 3. Failed & Unknown Mandatory Controls Table
	if len(s.ControlResults) > 0 {
		var attention []domain.ControlResult
		for _, cr := range s.ControlResults {
			if cr.Status == domain.ControlFail || (cr.Mandatory && (cr.Status == domain.ControlUnknown || cr.Status == domain.ControlError)) {
				attention = append(attention, cr)
			}
		}
		if len(attention) > 0 {
			maxShow := min(12, len(attention))
			cols := []tableColumn{
				{Header: "ID", MinWidth: 12, MaxWidth: 22, Weight: 1, Priority: 0, Wrap: true},
				{Header: "STATUS", MinWidth: 7, Weight: 0, Priority: 0},
				{Header: "SEV", MinWidth: 6, Weight: 0, Priority: 2},
				{Header: "CONTROL", MinWidth: 16, Weight: 4, Priority: 0, Wrap: true},
				{Header: "OBSERVED", MinWidth: 14, Weight: 3, Priority: 1, Wrap: true},
			}
			rows := make([]tableRow, 0, maxShow)
			for _, cr := range attention[:maxShow] {
				stText := string(cr.Status)
				stColor := t.warnFg
				if cr.Status == domain.ControlFail {
					stColor = t.failFg
				}
				plain := []string{
					Safe(cr.ID),
					stText,
					strings.ToUpper(Safe(cr.Severity)),
					Safe(cr.Title),
					Safe(nonEmptyStr(cr.Actual, cr.Reason)),
				}
				styled := []string{"", t.styled(stColor, true, stText), "", "", ""}
				rows = append(rows, tableRow{Plain: plain, Styled: styled})
			}
			body := t.renderTable(cols, rows, innerW)
			if len(attention) > maxShow {
				more := fmt.Sprintf("... %d more control(s) require attention; run 'lasa report --input <report.json> --interactive' to inspect all.", len(attention)-maxShow)
				body += "\n" + t.styled(t.muted, false, strings.Join(wrapLines(more, innerW), "\n"))
			}
			out = append(out, t.renderPanel("Controls Requiring Attention", fmt.Sprintf("%d of %d", len(attention), len(s.ControlResults)), body, t.width, t.warnFg))
		}
	}

	// 4. Package Inventory & Offline Vulnerability Status Panel
	if s.VulnDB != nil || len(s.Packages) > 0 {
		var pairs []kvPair
		badge := "OFFLINE"
		border := t.border
		pairs = append(pairs, kvPair{Label: "Packages", Value: fmt.Sprintf("%d installed packages inventoried", len(s.Packages))})
		if s.VulnDB != nil {
			db := s.VulnDB
			switch {
			case !db.Available:
				badge = "DB MISSING"
				border = t.warnFg
				pairs = append(pairs, kvPair{Label: "Advisory DB", Value: "Unavailable - " + Safe(db.Reason)})
			case db.Stale:
				badge = "DB STALE"
				border = t.warnFg
				updateCmd := "lasa db update"
				switch strings.ToLower(strings.TrimSpace(s.Host.OS)) {
				case "darwin":
					updateCmd = "lasa db update --platform macos"
				case "windows":
					updateCmd = "lasa db update --platform windows"
				}
				pairs = append(pairs, kvPair{Label: "Advisory DB", Value: fmt.Sprintf("Stale (%d hours old; %d advisories) - run '%s'", db.AgeHours, db.AdvisoryCount, updateCmd)})
			case !db.DistroCovered:
				badge = "UNCOVERED"
				border = t.warnFg
				pairs = append(pairs, kvPair{Label: "Advisory DB", Value: Safe(db.Reason)})
			default:
				badge = fmt.Sprintf("%d CVEs", len(s.Vulnerabilities))
				if len(s.Vulnerabilities) > 0 {
					border = t.failFg
				} else {
					border = t.passFg
				}
				pairs = append(pairs, kvPair{Label: "Advisory DB", Value: fmt.Sprintf("Fresh (%d hours old · %d advisories · %s)", db.AgeHours, db.AdvisoryCount, Safe(db.Source))})
			}
		}
		body := t.renderKVList(pairs, innerW)
		if len(s.Vulnerabilities) > 0 {
			maxV := min(8, len(s.Vulnerabilities))
			cols := []tableColumn{
				{Header: "CVE", MinWidth: 14, Weight: 2, Priority: 0, Wrap: true},
				{Header: "SEV", MinWidth: 6, Weight: 0, Priority: 1},
				{Header: "PACKAGE", MinWidth: 10, Weight: 2, Priority: 0, Wrap: true},
				{Header: "INSTALLED", MinWidth: 10, Weight: 2, Priority: 2},
				{Header: "FIXED", MinWidth: 10, Weight: 2, Priority: 3},
			}
			rows := make([]tableRow, 0, maxV)
			for _, v := range s.Vulnerabilities[:maxV] {
				rows = append(rows, tableRow{
					Plain: []string{
						Safe(v.ID),
						strings.ToUpper(Safe(v.Severity)),
						Safe(v.Package),
						Safe(v.InstalledVersion),
						Safe(nonEmptyStr(v.FixedVersion, "unfixed")),
					},
				})
			}
			body += "\n\n" + t.renderTable(cols, rows, innerW)
		}
		out = append(out, t.renderPanel("Package Vulnerability Intelligence", badge, body, t.width, border))
	}

	return out
}
