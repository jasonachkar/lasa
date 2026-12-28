package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
	"github.com/spf13/cobra"
)

type DoctorCheck struct {
	Name       string             `json:"name"`
	Required   bool               `json:"required"`
	State      domain.State       `json:"state"`
	Detail     string             `json:"detail"`
	Diagnostic *domain.Diagnostic `json:"diagnostic,omitempty"`
}

func doctorCommand() *cobra.Command {
	var format, reportPath string
	returnCommand := &cobra.Command{Use: "doctor", Short: "Inspect static scan visibility and optional sensor prerequisites", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if format != "json" && format != "terminal" {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use terminal or json", format))
		}
		checks, footerNote := collectPlatformDoctorChecks()
		unknownSummary := map[string]int{}
		if reportPath != "" {
			raw, err := storage.Read(reportPath, report.MaxInput)
			if err != nil {
				return failure("CONFIG_INVALID", "doctor", "--report", err)
			}
			snap, err := report.Decode(raw)
			if err != nil {
				return failure("CONFIG_INVALID", "doctor", "--report", fmt.Errorf("report failed schema or evidence validation"))
			}
			for cat, n := range assessment.SummarizeUnknowns(snap.ControlResults) {
				unknownSummary[string(cat)] = n
			}
			checks = append(checks, unknownDoctorChecks(snap)...)
		}
		for i := range checks {
			if d := checks[i].Diagnostic; d != nil {
				d.Impact = doctorImpact(checks[i])
			}
		}
		requiredOK := true
		for _, check := range checks {
			if check.Required && check.State != domain.Observed {
				requiredOK = false
			}
		}
		if format == "json" {
			payload := map[string]any{"schema": "lasa.doctor/v1", "at": time.Now().UTC(), "static_prerequisites_available": requiredOK, "checks": checks}
			if len(unknownSummary) > 0 {
				payload["unknown_categories"] = unknownSummary
			}
			raw, e := json.MarshalIndent(payload, "", "  ")
			if e != nil {
				return e
			}
			if e = write(c, raw, ""); e != nil {
				return e
			}
		} else if interactive(c) {
			var reqRows, optRows [][]string
			var fixes []report.TerminalItem
			for _, check := range checks {
				row := []string{strings.ReplaceAll(check.Name, "_", " "), doctorStatus(check), check.Detail}
				if check.Required {
					reqRows = append(reqRows, row)
				} else {
					optRows = append(optRows, row)
				}
				if d := check.Diagnostic; d != nil && d.Remediation != "" {
					fixes = append(fixes, report.TerminalItem{
						Status: doctorStatus(check),
						Title:  strings.ReplaceAll(check.Name, "_", " "),
						Detail: d.Remediation,
					})
				}
			}
			summary := "Static scan prerequisites are available."
			if !requiredOK {
				summary = "Some required checks could not be completed."
			}
			sections := []report.TerminalSection{
				{
					Title: "Required prerequisites",
					Table: &report.TerminalTable{Headers: []string{"Check", "Status", "Detail"}, Rows: reqRows, StatusCol: 1},
				},
				{
					Title: "Optional capabilities & environment",
					Table: &report.TerminalTable{Headers: []string{"Capability", "Status", "Detail"}, Rows: optRows, StatusCol: 1},
				},
			}
			if len(fixes) > 0 {
				sections = append(sections, report.TerminalSection{Title: "Actionable fixes", Items: fixes})
			}
			if e := show(c, "Doctor", summary, sections...); e != nil {
				return e
			}
		} else {
			var b strings.Builder
			fmt.Fprintf(&b, "LASA doctor: static prerequisites available=%t\n", requiredOK)
			for _, check := range checks {
				fmt.Fprintf(&b, "%s required=%t state=%s: %s\n", check.Name, check.Required, check.State, report.Safe(check.Detail))
				if d := check.Diagnostic; d != nil {
					fmt.Fprintf(&b, "  %s: %s [%s %s]\n", report.Safe(d.Code), report.Safe(d.Cause), report.Safe(d.Operation), report.Safe(d.Target))
					fmt.Fprintf(&b, "  affects: %s\n", report.Safe(d.Impact))
					if d.Remediation != "" {
						fmt.Fprintf(&b, "  hint: %s\n", report.Safe(d.Remediation))
					}
				}
			}
			if len(unknownSummary) > 0 {
				b.WriteString("UNKNOWN categories:\n")
				for _, cat := range []string{
					string(assessment.UnknownUnsupportedFeature),
					string(assessment.UnknownMissingPermission),
					string(assessment.UnknownMissingApplication),
					string(assessment.UnknownMissingIntegration),
					string(assessment.UnknownExpiredEvidence),
					string(assessment.UnknownCollectorDefect),
					string(assessment.UnknownMalformedEvidence),
					string(assessment.UnknownInsufficientVis),
					string(assessment.UnknownNotApplicable),
				} {
					if n := unknownSummary[cat]; n > 0 {
						fmt.Fprintf(&b, "  %s: %d\n", cat, n)
					}
				}
			}
			if footerNote != "" {
				b.WriteString(footerNote + "\n")
			}
			if e := write(c, []byte(b.String()), ""); e != nil {
				return e
			}
		}
		if !requiredOK {
			return &ExitError{2, nil}
		}
		return nil
	}}
	returnCommand.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	returnCommand.Flags().StringVar(&reportPath, "report", "", "classify UNKNOWN controls from a saved LASA report")
	return returnCommand
}

func unknownDoctorChecks(snap domain.Snapshot) []DoctorCheck {
	sum := assessment.SummarizeUnknowns(snap.ControlResults)
	var checks []DoctorCheck
	order := []assessment.UnknownCategory{
		assessment.UnknownUnsupportedFeature,
		assessment.UnknownMissingPermission,
		assessment.UnknownMissingApplication,
		assessment.UnknownMissingIntegration,
		assessment.UnknownExpiredEvidence,
		assessment.UnknownCollectorDefect,
		assessment.UnknownMalformedEvidence,
		assessment.UnknownInsufficientVis,
		assessment.UnknownNotApplicable,
	}
	for _, cat := range order {
		n := sum[cat]
		state := domain.Observed
		if n > 0 && cat != assessment.UnknownNotApplicable {
			state = domain.Unknown
		}
		checks = append(checks, DoctorCheck{
			Name:     "unknown_" + string(cat),
			Required: false,
			State:    state,
			Detail:   fmt.Sprintf("%d controls classified as %s", n, cat),
		})
	}
	return checks
}

func doctorStatus(check DoctorCheck) string {
	if check.Diagnostic != nil && check.Diagnostic.Code == "HOST_UNSUPPORTED" {
		return "UNSUPPORTED"
	}
	switch check.State {
	case domain.Observed:
		return "PASS"
	case domain.NotObserved:
		return "FAIL"
	case domain.NotApplicable:
		return "UNSUPPORTED"
	default:
		return "UNAVAILABLE"
	}
}

func classifyEnvironment(osrelease string, wslInterop, dockerenv, containerenv bool) (string, string) {
	lower := strings.ToLower(osrelease)
	switch {
	case strings.Contains(lower, "microsoft") || strings.Contains(lower, "wsl") || wslInterop:
		return "WSL2 (" + osrelease + ")", "; Windows processes and listeners are not visible; with NAT networking, listeners on all addresses can be reachable from Windows through localhost forwarding, and with mirrored networking they share the Windows interfaces; securityfs is usually not mounted, so LSM and lockdown controls stay unknown"
	case strings.Contains(lower, "gvisor"):
		return "gVisor sandbox", "; the sandbox kernel presents a partial, emulated view of the host"
	case dockerenv || containerenv:
		return "container", "; results describe the container's view, not the host; use --profile container to record that scope"
	}
	return "native Linux host", ""
}

func doctorImpact(check DoctorCheck) string {
	switch {
	case check.Required:
		return "scans cannot run until this prerequisite is available"
	case strings.HasPrefix(check.Name, "ebpf_"):
		return "only --profile sensor; static scans are unaffected"
	case check.Name == "mount_visibility":
		return "mount and read-only context in reports will be unknown"
	}
	return "optional context only; scans still run"
}
