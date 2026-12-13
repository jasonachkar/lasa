package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/monitor/fim"
	"github.com/jasonachkar/lasa/internal/policy"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

func remediateCommand() *cobra.Command {
	var input, format, output string
	c := &cobra.Command{
		Use:     "remediate",
		Short:   "Simulate counterfactual remediation impact from a saved report (read-only)",
		Long:    "Analyze a saved LASA JSON report offline and rank non-mutating remediation actions by the number of failed controls, mandatory baseline blockers, and findings each action resolves. LASA never modifies the host.",
		Example: "  lasa remediate --input scan.json\n  lasa remediate --input scan.json --format json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("use terminal or json"))
			}
			snap, err := readReport(c, input)
			if err != nil {
				return err
			}
			plan := remediation.Simulate(&snap)
			if format == "json" {
				raw, merr := json.MarshalIndent(plan, "", "  ")
				if merr != nil {
					return merr
				}
				return write(c, raw, output)
			}
			items := make([]report.TerminalItem, 0, len(plan.Actions))
			for _, a := range plan.Actions {
				detail := fmt.Sprintf("impact=%d · mandatory=%d · blast=%s · restart=%t · %s", a.ImpactScore, a.MandatoryResolved, a.BlastRadius, a.RestartRequired, a.RemediationGuidance)
				items = append(items, report.TerminalItem{Status: "ACTION", Title: a.Title, Detail: detail})
			}
			if len(items) == 0 {
				items = append(items, report.TerminalItem{Status: "PASS", Title: "No failed controls or unsuppressed findings require remediation."})
			}
			sec := []report.TerminalSection{{Title: "Prioritized non-mutating remediation actions", Items: items}}
			b := report.RenderText("Remediation Impact Plan (read-only)", fmt.Sprintf("%d failed control(s) · %d finding(s)", plan.TotalFailures, plan.TotalFindings), sec, terminalOptions(c))
			return write(c, b, output)
		},
	}
	c.Flags().StringVar(&input, "input", "", "saved JSON report, or - for standard input")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	c.Flags().StringVar(&output, "output", "", "private atomic destination")
	_ = c.MarkFlagRequired("input")
	return c
}

func policyCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "policy",
		Short: "Evaluate declarative YAML security policies (lasa.policy/v1) offline",
	}
	var policyPath, input, format, output string
	check := &cobra.Command{
		Use:     "check",
		Short:   "Evaluate a lasa.policy/v1 YAML policy against a saved JSON report",
		Example: "  lasa policy check --policy policy.yaml --input scan.json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("use terminal or json"))
			}
			doc, err := policy.LoadFile(policyPath)
			if err != nil {
				return failure("CONFIG_INVALID", "load_policy", policyPath, err)
			}
			snap, err := readReport(c, input)
			if err != nil {
				return err
			}
			res := policy.Evaluate(doc, &snap)
			if format == "json" {
				raw, merr := json.MarshalIndent(res, "", "  ")
				if merr != nil {
					return merr
				}
				if werr := write(c, raw, output); werr != nil {
					return werr
				}
			} else {
				items := make([]report.TerminalItem, 0, len(res.Outcomes))
				for _, o := range res.Outcomes {
					items = append(items, report.TerminalItem{Status: o.Status, Title: o.ID + ": " + o.Title, Detail: o.Detail})
				}
				sec := []report.TerminalSection{{Title: "Policy rule outcomes", Items: items}}
				summary := fmt.Sprintf("passed=%t · failed=%d · inconclusive=%d", res.Passed, res.FailedCount, res.Inconclusive)
				b := report.RenderText("Declarative Policy Evaluation · "+res.PolicyName, summary, sec, terminalOptions(c))
				if werr := write(c, b, output); werr != nil {
					return werr
				}
			}
			if !res.Passed {
				return &ExitError{Code: 4}
			}
			return nil
		},
	}
	check.Flags().StringVar(&policyPath, "policy", "", "path to lasa.policy/v1 YAML policy file")
	check.Flags().StringVar(&input, "input", "", "saved JSON report, or - for standard input")
	check.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	check.Flags().StringVar(&output, "output", "", "private atomic destination")
	_ = check.MarkFlagRequired("policy")
	_ = check.MarkFlagRequired("input")
	root.AddCommand(check)
	return root
}

func monitorCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "monitor",
		Short: "Opt-in bounded runtime monitoring (never enabled during ordinary scans)",
	}
	var paths []string
	var duration time.Duration
	var maxEvents int
	var output string
	fimCmd := &cobra.Command{
		Use:     "fim",
		Short:   "Opt-in bounded Linux inotify file integrity monitoring",
		Example: "  lasa monitor fim --paths /etc/ssh,/etc/sudoers.d --duration 30s --output fim.json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if len(paths) == 0 {
				return failure("CONFIG_INVALID", "validate", "--paths", fmt.Errorf("specify at least one path to monitor"))
			}
			if duration <= 0 || duration > 24*time.Hour {
				return failure("CONFIG_INVALID", "validate", "--duration", fmt.Errorf("--duration must be between 1ms and 24h"))
			}
			sum, err := fim.Watch(c.Context(), fim.Options{
				Paths:     paths,
				Duration:  duration,
				MaxEvents: maxEvents,
			})
			if err != nil {
				return failure("MONITOR_FAILED", "watch", strings.Join(paths, ","), err)
			}
			raw, merr := json.MarshalIndent(sum, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, raw, output)
		},
	}
	fimCmd.Flags().StringSliceVar(&paths, "paths", nil, "comma-separated directories or files to monitor via inotify")
	fimCmd.Flags().DurationVar(&duration, "duration", 10*time.Second, "bounded monitoring duration (e.g., 10s, 5m)")
	fimCmd.Flags().IntVar(&maxEvents, "max-events", fim.DefaultMaxEvents, "maximum recorded inotify events before flagging gap")
	fimCmd.Flags().StringVar(&output, "output", "", "private atomic JSON destination")
	root.AddCommand(fimCmd)
	return root
}
