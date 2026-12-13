package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/collector/filesystem"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/monitor/fim"
	"github.com/jasonachkar/lasa/internal/policy"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

func remediateCommand() *cobra.Command {
	var input, format, output string
	runSim := func(c *cobra.Command, inPath, fmtName, outPath string) error {
		if fmtName != "terminal" && fmtName != "json" {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("use terminal or json"))
		}
		snap, err := readReport(c, inPath)
		if err != nil {
			return err
		}
		plan := remediation.Simulate(&snap)
		if fmtName == "json" {
			raw, merr := json.MarshalIndent(plan, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, raw, outPath)
		}
		items := make([]report.TerminalItem, 0, len(plan.Actions))
		for _, a := range plan.Actions {
			modeLabel := "recommendation-only"
			if a.Executable {
				modeLabel = "executable-low-risk"
			}
			cfSummary := ""
			if a.Counterfactual != nil {
				cfSummary = " · sim=" + a.Counterfactual.Outcome
			}
			detail := fmt.Sprintf("impact=%d · risk=%s · %s%s · %s", a.ImpactScore, a.RiskTier, modeLabel, cfSummary, a.RemediationGuidance)
			items = append(items, report.TerminalItem{Status: "ACTION", Title: a.Title, Detail: detail})
		}
		if len(items) == 0 {
			items = append(items, report.TerminalItem{Status: "PASS", Title: "No failed controls or unsuppressed findings require remediation."})
		}
		sec := []report.TerminalSection{{Title: "Prioritized counterfactual remediation actions", Items: items}}
		b := report.RenderText("Remediation Impact Plan (read-only)", fmt.Sprintf("%d failed control(s) · %d finding(s) · digest=%s", plan.TotalFailures, plan.TotalFindings, plan.PlanDigest[:min(12, len(plan.PlanDigest))]), sec, terminalOptions(c))
		return write(c, b, outPath)
	}

	c := &cobra.Command{
		Use:     "remediate",
		Short:   "Simulate counterfactual remediation impact or run explicitly authorized low-risk remediation",
		Long:    "Analyze a saved LASA JSON report offline to generate typed counterfactual remediation plans, verify post-remediation snapshots, or apply/rollback explicitly approved low-risk reversible operations. Ordinary scanning remains strictly read-only.",
		Example: "  lasa remediate --input scan.json\n  lasa remediate plan --input scan.json --output plan.json\n  lasa remediate apply --plan plan.json --dry-run\n  lasa remediate verify --before old.json --after new.json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if strings.TrimSpace(input) == "" {
				return failure("CONFIG_INVALID", "validate", "--input", fmt.Errorf("specify --input or use a subcommand (plan, simulate, apply, verify, rollback)"))
			}
			return runSim(c, input, format, output)
		},
	}
	c.Flags().StringVar(&input, "input", "", "saved JSON report, or - for standard input")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	c.Flags().StringVar(&output, "output", "", "private atomic destination")

	// Subcommand: lasa remediate plan
	var planIn, planOut string
	planCmd := &cobra.Command{
		Use:   "plan",
		Short: "Generate a host-bound, digest-protected remediation plan JSON (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runSim(c, planIn, "json", planOut)
		},
	}
	planCmd.Flags().StringVar(&planIn, "input", "", "saved JSON report")
	planCmd.Flags().StringVar(&planOut, "output", "", "private atomic JSON destination")
	_ = planCmd.MarkFlagRequired("input")

	// Subcommand: lasa remediate simulate
	var simIn, simFmt, simOut string
	simCmd := &cobra.Command{
		Use:   "simulate",
		Short: "Run counterfactual remediation simulation over a saved report (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runSim(c, simIn, simFmt, simOut)
		},
	}
	simCmd.Flags().StringVar(&simIn, "input", "", "saved JSON report")
	simCmd.Flags().StringVar(&simFmt, "format", "terminal", "terminal or json")
	simCmd.Flags().StringVar(&simOut, "output", "", "private atomic destination")
	_ = simCmd.MarkFlagRequired("input")

	// Subcommand: lasa remediate apply (experimental, strictly locally host-bound)
	var applyPlanPath, approveDigest, recoveryDir, applyOut string
	var dryRun bool
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply allowlisted low-risk reversible remediation actions from an approved plan (experimental)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			localHost, herr := remediation.ResolveLocalHostIdentity()
			if herr != nil {
				return failure("REMEDIATION_REJECTED", "resolve_host_identity", applyPlanPath, herr)
			}
			opts := remediation.ApplyOptions{
				LocalHost:      &localHost,
				ApprovedDigest: approveDigest,
				DryRun:         dryRun,
				RecoveryDir:    recoveryDir,
				Policy:         remediation.TrustedOperationPolicy{AllowedRoot: "/"},
			}
			plan, err := remediation.LoadAndValidatePlan(applyPlanPath, opts)
			if err != nil {
				return failure("REMEDIATION_REJECTED", "validate_plan", applyPlanPath, err)
			}
			recs, err := remediation.ApplyPlan(plan, opts)
			// Always preserve partial execution records even when a later action fails!
			if len(recs) > 0 {
				if raw, merr := json.MarshalIndent(recs, "", "  "); merr == nil {
					_ = write(c, raw, applyOut)
				}
			}
			if err != nil {
				return failure("REMEDIATION_FAILED", "apply", applyPlanPath, err)
			}
			if len(recs) == 0 {
				return write(c, []byte("[]\n"), applyOut)
			}
			return nil
		},
	}
	applyCmd.Flags().StringVar(&applyPlanPath, "plan", "", "path to lasa.remediation-plan/v1 JSON plan")
	applyCmd.Flags().StringVar(&approveDigest, "approve-digest", "", "explicit SHA-256 plan digest approval required when --dry-run=false")
	applyCmd.Flags().StringVar(&recoveryDir, "recovery-dir", "", "trusted 0700 directory owned by caller for rollback bundles and execution journal")
	applyCmd.Flags().BoolVar(&dryRun, "dry-run", true, "verify preconditions without mutating host state (default true)")
	applyCmd.Flags().StringVar(&applyOut, "output", "", "private atomic JSON destination")
	_ = applyCmd.MarkFlagRequired("plan")

	// Subcommand: lasa remediate verify
	var beforePath, afterPath, controlID, verifyOut string
	verifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify remediation outcomes between before and after snapshots (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			before, err := readReport(c, beforePath)
			if err != nil {
				return err
			}
			after, err := readReport(c, afterPath)
			if err != nil {
				return err
			}
			var results []remediation.VerificationResult
			if controlID != "" {
				results = append(results, remediation.Verify(&before, &after, remediation.Action{
					ID: "VERIFY-" + controlID, ControlID: controlID, TargetResource: controlID,
				}))
			} else {
				for _, cr := range before.ControlResults {
					if cr.Status == "FAIL" {
						results = append(results, remediation.Verify(&before, &after, remediation.Action{
							ID: "VERIFY-" + cr.ID, ControlID: cr.ID, TargetResource: cr.ID,
						}))
					}
				}
			}
			raw, merr := json.MarshalIndent(results, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, raw, verifyOut)
		},
	}
	verifyCmd.Flags().StringVar(&beforePath, "before", "", "pre-remediation JSON snapshot")
	verifyCmd.Flags().StringVar(&afterPath, "after", "", "post-remediation JSON snapshot")
	verifyCmd.Flags().StringVar(&controlID, "control", "", "optional specific control ID to verify")
	verifyCmd.Flags().StringVar(&verifyOut, "output", "", "private atomic JSON destination")
	_ = verifyCmd.MarkFlagRequired("before")
	_ = verifyCmd.MarkFlagRequired("after")

	// Subcommand: lasa remediate rollback
	var bundlePath, rbOut string
	rbCmd := &cobra.Command{
		Use:   "rollback",
		Short: "Restore an explicitly applied low-risk operation from its private rollback bundle",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			rec, err := remediation.Rollback(bundlePath)
			if err != nil {
				return failure("ROLLBACK_FAILED", "rollback", bundlePath, err)
			}
			raw, merr := json.MarshalIndent(rec, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, raw, rbOut)
		},
	}
	rbCmd.Flags().StringVar(&bundlePath, "bundle", "", "path to lasa.remediation-rollback/v1 JSON bundle")
	rbCmd.Flags().StringVar(&rbOut, "output", "", "private atomic JSON destination")
	_ = rbCmd.MarkFlagRequired("bundle")

	c.AddCommand(planCmd, simCmd, applyCmd, verifyCmd, rbCmd)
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
	var duration, coalesce time.Duration
	var maxEvents, maxWatches int
	var recursive, sameDevice, reassess bool
	var checkpointPath, output string
	fimCmd := &cobra.Command{
		Use:     "fim",
		Short:   "Opt-in bounded Linux inotify file integrity monitoring (time-bounded session)",
		Example: "  lasa monitor fim --paths /etc/ssh,/etc/sudoers.d --recursive --reassess --duration 30s --checkpoint /var/lib/lasa/fim.cp --output fim.json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if len(paths) == 0 {
				return failure("CONFIG_INVALID", "validate", "--paths", fmt.Errorf("specify at least one path to monitor"))
			}
			if duration <= 0 || duration > 24*time.Hour {
				return failure("CONFIG_INVALID", "validate", "--duration", fmt.Errorf("--duration must be between 1ms and 24h"))
			}
			sum, err := fim.Watch(c.Context(), fim.Options{
				Paths:          paths,
				Duration:       duration,
				MaxWatches:     maxWatches,
				MaxEvents:      maxEvents,
				Recursive:      recursive,
				SameDeviceOnly: sameDevice,
				CoalesceWindow: coalesce,
				CheckpointPath: checkpointPath,
			})
			if err != nil {
				return failure("MONITOR_FAILED", "watch", strings.Join(paths, ","), err)
			}
			// Bounded event-driven targeted security reassessment (read-only; never runs full-host scan).
			if reassess && len(sum.Events) > 0 {
				reRes, rerr := fim.ScheduleReassessment(c.Context(), sum.Events, 10*time.Second, func(rctx context.Context, domains, controls []string) (string, error) {
					seenRoots := map[string]bool{}
					var targetRoots []string
					for _, ev := range sum.Events {
						if ev.Path != "" && !seenRoots[ev.Path] && len(targetRoots) < 32 {
							seenRoots[ev.Path] = true
							targetRoots = append(targetRoots, ev.Path)
						}
					}
					cfg := config.Config{
						Roots:    targetRoots,
						MaxFiles: 256,
						MaxDepth: 1,
					}
					hostID := domain.Hash("lasa.fim-reassess/v1", strings.Join(paths, ","))
					batch := (filesystem.Collector{Config: cfg, HostID: hostID}).Collect(rctx)
					snap := domain.Snapshot{
						Host:         domain.Host{ID: hostID, OS: "linux"},
						Platform:     &domain.PlatformInfo{Environment: "native"},
						Files:        batch.Files,
						Observations: batch.Observations,
						Coverage:     []domain.Coverage{batch.Coverage},
					}
					ctrlRes, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "server"})
					want := map[string]bool{}
					for _, cid := range controls {
						want[cid] = true
					}
					var evalIDs, failIDs, unkIDs []string
					for _, cr := range ctrlRes {
						if !want[cr.ID] {
							continue
						}
						evalIDs = append(evalIDs, cr.ID)
						switch cr.Status {
						case domain.ControlFail:
							failIDs = append(failIDs, cr.ID)
						case domain.ControlUnknown, domain.ControlError:
							unkIDs = append(unkIDs, cr.ID)
						}
					}
					sum.Reassessment = &fim.ReassessmentResult{
						TriggeredAt:  time.Now().UTC(),
						EventCount:   len(sum.Events),
						Domains:      domains,
						Controls:     controls,
						EvaluatedIDs: evalIDs,
						FailedIDs:    failIDs,
						UnknownIDs:   unkIDs,
						Detail:       fmt.Sprintf("reassessed %d targeted control(s) over %d collected file(s): failed=%d unknown=%d", len(evalIDs), len(batch.Files), len(failIDs), len(unkIDs)),
					}
					return sum.Reassessment.Detail, nil
				})
				if rerr == nil && sum.Reassessment == nil {
					sum.Reassessment = &reRes
				}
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
	fimCmd.Flags().BoolVar(&recursive, "recursive", true, "recursively watch subdirectories and dynamically watch newly created or moved-in directories")
	fimCmd.Flags().BoolVar(&sameDevice, "same-device", true, "do not cross mount boundaries when recursing")
	fimCmd.Flags().IntVar(&maxWatches, "max-watches", fim.DefaultMaxWatches, "maximum inotify watch descriptors before reporting coverage gap")
	fimCmd.Flags().IntVar(&maxEvents, "max-events", fim.DefaultMaxEvents, "maximum recorded inotify events before flagging backpressure gap")
	fimCmd.Flags().DurationVar(&coalesce, "coalesce", 0, "optional debounce window to coalesce burst writes to the same path")
	fimCmd.Flags().BoolVar(&reassess, "reassess", false, "run bounded read-only targeted control reassessment over changed paths when events occur")
	fimCmd.Flags().StringVar(&checkpointPath, "checkpoint", "", "optional persistent private checkpoint path for restart recovery")
	fimCmd.Flags().StringVar(&output, "output", "", "private atomic JSON destination")
	root.AddCommand(fimCmd)
	return root
}
