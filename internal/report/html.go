package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/explain"
)

//go:embed html_report.gohtml
var reportMarkup string

//go:embed html_report.css
var reportStyles string

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"safe": func(value any) string { return Safe(fmt.Sprint(value)) },
}).Parse(strings.Replace(reportMarkup, "{{/* REPORT_STYLES */}}", reportStyles, 1)))

type htmlFinding struct {
	Index                                     int
	Finding                                   domain.Finding
	Short, Subject, Why, Suggestion, Exposure string
	Impact                                    string
	Caveats                                   []string
	Evidence                                  []domain.Observation
	Detail                                    explain.Detail
	// Baseline is set for control findings, whose detail replaces the
	// generic scenario, impact and prerequisite fields.
	Baseline bool
}

type severityCount struct {
	Severity string
	Count    int
}

type reasonCount struct {
	Code  string
	Count int
}

func htmlReportTitle(hostOS string) string {
	switch strings.ToLower(strings.TrimSpace(hostOS)) {
	case "windows":
		return "Windows attack surface report"
	case "darwin", "macos":
		return "macOS attack surface report"
	case "linux", "":
		return "Linux attack surface report"
	default:
		return Safe(hostOS) + " attack surface report"
	}
}

func html(s domain.Snapshot) ([]byte, error) {
	s = domain.SanitizeSnapshot(s)
	v := newView(s)
	ids := ShortIDs(s.Findings)
	common := commonWarnings(s.Findings)
	observations := make(map[string]domain.Observation, len(s.Observations))
	for _, o := range s.Observations {
		observations[o.ID] = o
	}
	totals := summarizeFindings(s.Findings)
	data := struct {
		S                                                    domain.Snapshot
		Heading, Version, Started, Duration, Coverage, Scope string
		ConclusivePct                                        string
		Active, Suppressed                                   int
		Findings                                             []htmlFinding
		Counts                                               []severityCount
		UnknownReasons                                       []reasonCount
		Gaps, Expected                                       []diagnosticGroup
		Notes                                                []string
	}{
		S: s, Heading: htmlReportTitle(s.Host.OS), Version: scannerVersion(s), Duration: scanDuration(s), Coverage: coverageStatus(s), Scope: scanScope(s),
		Active: totals.active, Suppressed: totals.suppressed,
	}
	if s.Assessment != nil {
		data.ConclusivePct = fmt.Sprintf("%.1f%%", s.Assessment.ConclusivePercent())
		if s.Assessment.AssuranceMetrics != nil {
			for code, n := range s.Assessment.AssuranceMetrics.ReasonCodeBreakdown {
				if n > 0 && code != "OK" && code != "NOT_APPLICABLE" {
					data.UnknownReasons = append(data.UnknownReasons, reasonCount{Code: code, Count: n})
				}
			}
			// Deterministic descending count, then code.
			for i := 0; i < len(data.UnknownReasons); i++ {
				for j := i + 1; j < len(data.UnknownReasons); j++ {
					if data.UnknownReasons[j].Count > data.UnknownReasons[i].Count ||
						(data.UnknownReasons[j].Count == data.UnknownReasons[i].Count && data.UnknownReasons[j].Code < data.UnknownReasons[i].Code) {
						data.UnknownReasons[i], data.UnknownReasons[j] = data.UnknownReasons[j], data.UnknownReasons[i]
					}
				}
			}
		}
	}
	if !s.Started.IsZero() {
		data.Started = s.Started.UTC().Format("02 Jan 2006, 15:04 UTC")
	}
	service := explain.New(s)
	for index, f := range sortedFindings(s.Findings) {
		h := htmlFinding{Index: index + 1, Finding: f, Short: ids[f.ID], Subject: v.subject(f), Why: v.why(f), Suggestion: v.suggestion(f), Exposure: v.exposure(f)}
		h.Detail = service.Finding(f)
		h.Baseline = f.ScoreVersion == "lasa.control/v1"
		if f.Path.PotentialImpact != f.Description && f.Path.PotentialImpact != f.Path.ConditionalStep {
			h.Impact = f.Path.PotentialImpact
		}
		for _, warning := range f.Warnings {
			if !common[warning] {
				h.Caveats = append(h.Caveats, warning)
			}
		}
		for _, id := range f.Evidence {
			if observation, ok := observations[id]; ok {
				h.Evidence = append(h.Evidence, observation)
			}
		}
		data.Findings = append(data.Findings, h)
	}
	for _, severity := range severityOrder {
		data.Counts = append(data.Counts, severityCount{severity, totals.bySeverity[severity]})
	}
	for _, group := range groupDiagnostics(s.Diagnostics) {
		if group.Expected {
			data.Expected = append(data.Expected, group)
		} else {
			data.Gaps = append(data.Gaps, group)
		}
	}
	for _, finding := range s.Findings {
		for _, warning := range finding.Warnings {
			if common[warning] {
				data.Notes = append(data.Notes, warning)
				delete(common, warning)
			}
		}
	}
	var out bytes.Buffer
	err := htmlTemplate.Execute(&out, data)
	return out.Bytes(), err
}
