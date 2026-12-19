package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
		Example: "  lasa remediate --input scan.json\n  lasa remediate plan --input scan.json --output plan.json\n  lasa remediate apply --plan plan.json --dry-run\n  lasa remediate verify --plan plan.json --before old.json --after new.json\n  lasa remediate verify --before old.json --after new.json --control LASA-FS-004",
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
	var applyPlanPath, approveDigest, recoveryDir, applyOut, applySigningKeyDir string
	var dryRun, applyRequireAuth bool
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
				LocalHost:                    &localHost,
				ApprovedDigest:               approveDigest,
				DryRun:                       dryRun,
				RecoveryDir:                  recoveryDir,
				Policy:                       remediation.TrustedOperationPolicy{AllowedRoot: "/"},
				SigningKeyDir:                applySigningKeyDir,
				RequireAuthenticatedEvidence: applyRequireAuth,
			}
			plan, err := remediation.LoadAndValidatePlan(applyPlanPath, opts)
			if err != nil {
				return failure("REMEDIATION_REJECTED", "validate_plan", applyPlanPath, err)
			}
			recs, applyErr := remediation.ApplyPlan(plan, opts)
			return reportApplyOutcome(func(data []byte) error { return write(c, data, applyOut) }, recs, applyErr, applyPlanPath, applyOut, recoveryDir)
		},
	}
	applyCmd.Flags().StringVar(&applyPlanPath, "plan", "", "path to lasa.remediation-plan/v1 JSON plan")
	applyCmd.Flags().StringVar(&approveDigest, "approve-digest", "", "explicit SHA-256 plan digest approval required when --dry-run=false")
	applyCmd.Flags().StringVar(&recoveryDir, "recovery-dir", "", "trusted 0700 directory owned by caller for rollback bundles and execution journal")
	applyCmd.Flags().BoolVar(&dryRun, "dry-run", true, "verify preconditions without mutating host state (default true)")
	applyCmd.Flags().StringVar(&applySigningKeyDir, "signing-key-dir", "", "optional absolute 0700 directory with a LASA Ed25519 signing identity for authenticated journals")
	applyCmd.Flags().BoolVar(&applyRequireAuth, "require-authenticated", false, "refuse non-dry-run mutation unless journal signing succeeds")
	applyCmd.Flags().StringVar(&applyOut, "output", "", "private atomic JSON destination")
	_ = applyCmd.MarkFlagRequired("plan")

	// Subcommand: lasa remediate verify
	var beforePath, afterPath, verifyPlanPath, verifyActionID, verifyJournalPath, controlID, verifyOut string
	var verifyAttemptID, verifyTrustedKey, verifyTrustStore, verifyMinAssurance, verifyRecoveryDir string
	var verifyRequireAuth, verifyRequireEndToEnd bool
	verifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify planned remediation operations or run historical control posture comparisons (read-only)",
		Long:  "Compare pre- and post-remediation LASA JSON snapshots offline. Use --plan to strictly verify an original remediation plan's targeted actions (enforcing chronology, snapshot_scan_id, execution scope, canonical policy fingerprint, exact resource identity, and exact planned postconditions), optionally adding --journal for local execution correlation and --require-authenticated for Ed25519 provenance against an independently trusted public key. Omit --plan for a general historical control-level posture comparison.",
		Example: "  lasa remediate verify --plan plan.json --before before.json --after after.json\n" +
			"  lasa remediate verify --plan plan.json --journal journal.json --before before.json --after after.json\n" +
			"  lasa remediate verify --plan plan.json --journal journal.json --before before.json --after after.json --require-authenticated --trusted-key pubkey.json\n" +
			"  lasa remediate verify --plan plan.json --action REM-DIR-1234abcd --before before.json --after after.json\n" +
			"  lasa remediate verify --before before.json --after after.json --control LASA-FS-004",
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if verifyPlanPath != "" && controlID != "" {
				return failure("CONFIG_INVALID", "validate", "--control", fmt.Errorf("--plan (strict plan verification) and --control (historical control comparison) cannot be combined; use --action with --plan"))
			}
			if verifyActionID != "" && verifyPlanPath == "" {
				return failure("CONFIG_INVALID", "validate", "--action", fmt.Errorf("--action requires --plan"))
			}
			if verifyJournalPath != "" && verifyPlanPath == "" {
				return failure("CONFIG_INVALID", "validate", "--journal", fmt.Errorf("--journal requires --plan"))
			}
			if (verifyRequireAuth || verifyRequireEndToEnd) && verifyJournalPath == "" {
				return failure("CONFIG_INVALID", "validate", "--require-authenticated", fmt.Errorf("--require-authenticated and --require-end-to-end-authenticated require --journal"))
			}
			if (verifyRequireAuth || verifyRequireEndToEnd) && verifyTrustedKey == "" && verifyTrustStore == "" {
				return failure("CONFIG_INVALID", "validate", "--require-authenticated", fmt.Errorf("--require-authenticated and --require-end-to-end-authenticated require --trusted-key or --trust-store-dir"))
			}
			if verifyAttemptID != "" && verifyJournalPath == "" {
				return failure("CONFIG_INVALID", "validate", "--attempt", fmt.Errorf("--attempt requires --journal"))
			}
			if (verifyTrustedKey != "" || verifyTrustStore != "") && verifyPlanPath == "" {
				return failure("CONFIG_INVALID", "validate", "--trusted-key", fmt.Errorf("trusted key options require --plan"))
			}
			if verifyMinAssurance != "" && verifyPlanPath == "" {
				return failure("CONFIG_INVALID", "validate", "--min-assurance", fmt.Errorf("--min-assurance requires --plan"))
			}
			if verifyRecoveryDir != "" && verifyPlanPath == "" {
				return failure("CONFIG_INVALID", "validate", "--recovery-dir", fmt.Errorf("--recovery-dir requires --plan"))
			}
			before, err := readReport(c, beforePath)
			if err != nil {
				return err
			}
			after, err := readReport(c, afterPath)
			if err != nil {
				return err
			}
			results := make([]remediation.VerificationResult, 0)
			if verifyPlanPath != "" {
				plan, perr := remediation.LoadPlanForVerify(verifyPlanPath)
				if perr != nil {
					return failure("REMEDIATION_REJECTED", "load_plan", verifyPlanPath, perr)
				}
				planResults, verr := remediation.VerifyPlanWithOptions(&before, &after, plan, remediation.VerifyOptions{
					ActionFilter:                 verifyActionID,
					JournalPath:                  verifyJournalPath,
					AttemptID:                    verifyAttemptID,
					RequireAuthenticated:         verifyRequireAuth,
					RequireEndToEndAuthenticated: verifyRequireEndToEnd,
					TrustedKeyPath:               verifyTrustedKey,
					TrustStoreDir:                verifyTrustStore,
					RecoveryDir:                  verifyRecoveryDir,
					MinAssurance:                 verifyMinAssurance,
				})
				if verr != nil {
					return failure("CONFIG_INVALID", "verify_plan", verifyActionID, verr)
				}
				results = append(results, planResults...)
			} else if controlID != "" {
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
			if werr := write(c, append(raw, '\n'), verifyOut); werr != nil {
				return werr
			}
			// Strict workflows return nonzero when requested assurance is not met,
			// while still emitting complete JSON results above.
			if verifyPlanPath != "" && (verifyRequireAuth || verifyRequireEndToEnd || verifyMinAssurance != "") {
				if len(results) == 0 {
					return failure("VERIFICATION_FAILED", "min_assurance", verifyPlanPath, fmt.Errorf("no verification results produced; cannot satisfy strict assurance requirement"))
				}
				minNorm := strings.ToLower(strings.TrimSpace(verifyMinAssurance))
				wantAuthMin := verifyRequireAuth || verifyRequireEndToEnd || minNorm == "authenticated" || minNorm == "end_to_end_authenticated"
				wantEndToEnd := verifyRequireEndToEnd || minNorm == "end_to_end_authenticated"
				for _, r := range results {
					if wantEndToEnd && (r.Status != remediation.VerifyAuthenticated || r.Decision.EndToEndAuthenticated != remediation.DimVerified) {
						return failure("VERIFICATION_FAILED", "require_end_to_end_authenticated", r.ActionID, fmt.Errorf("status=%s scope=%s e2e=%s: %s", r.Status, r.Decision.VerificationScopeClass, r.Decision.EndToEndAuthenticated, r.Detail))
					}
					if wantAuthMin && r.Status != remediation.VerifyAuthenticated {
						return failure("VERIFICATION_FAILED", "require_authenticated", r.ActionID, fmt.Errorf("status=%s mode=%s signature=%s: %s", r.Status, r.VerificationMode, r.SignatureStatus, r.Detail))
					}
					if verifyMinAssurance != "" && r.Status == remediation.VerifyIncomparable {
						return failure("VERIFICATION_FAILED", "min_assurance", r.ActionID, fmt.Errorf("min-assurance %q not satisfied: %s", verifyMinAssurance, r.Detail))
					}
				}
			}
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&verifyPlanPath, "plan", "", "approved lasa.remediation-plan/v1 JSON plan for strict resource-specific verification")
	verifyCmd.Flags().StringVar(&verifyActionID, "action", "", "optional specific action ID inside --plan to verify")
	verifyCmd.Flags().StringVar(&verifyJournalPath, "journal", "", "optional read-only lasa.remediation-journal/v1 JSON path for local execution correlation")
	verifyCmd.Flags().StringVar(&verifyAttemptID, "attempt", "", "optional execution attempt ID when a journal contains multiple attempts")
	verifyCmd.Flags().BoolVar(&verifyRequireAuth, "require-authenticated", false, "require a valid Ed25519 journal signature against an independently trusted public key")
	verifyCmd.Flags().BoolVar(&verifyRequireEndToEnd, "require-end-to-end-authenticated", false, "require authenticated journal provenance, trusted signatures on BOTH before and after snapshots, verified current state, and same-boot continuity")
	verifyCmd.Flags().StringVar(&verifyTrustedKey, "trusted-key", "", "path to a lasa.evidence-pubkey/v1 JSON public key trusted for this verification")
	verifyCmd.Flags().StringVar(&verifyTrustStore, "trust-store-dir", "", "absolute 0700 directory containing trusted_keys.json")
	verifyCmd.Flags().StringVar(&verifyRecoveryDir, "recovery-dir", "", "trusted 0700 recovery directory for strict recovery-artifact verification (never uses absolute paths from imported journals)")
	verifyCmd.Flags().StringVar(&verifyMinAssurance, "min-assurance", "", "minimum assurance: planned_operation | exact_postcondition | journal_correlated | authenticated | end_to_end_authenticated")
	verifyCmd.Flags().StringVar(&beforePath, "before", "", "pre-remediation JSON snapshot")
	verifyCmd.Flags().StringVar(&afterPath, "after", "", "post-remediation JSON snapshot")
	verifyCmd.Flags().StringVar(&controlID, "control", "", "optional specific control ID for historical control-level comparison (without --plan)")
	verifyCmd.Flags().StringVar(&verifyOut, "output", "", "private atomic JSON destination")
	_ = verifyCmd.MarkFlagRequired("before")
	_ = verifyCmd.MarkFlagRequired("after")

	// Subcommand: lasa remediate rollback
	var bundlePath, rbRecoveryDir, rbOut, rbSigningKeyDir, rbTrustStoreDir, rbTrustedKey, rbSuccessorAuth string
	var rbEmergency bool
	rbCmd := &cobra.Command{
		Use:   "rollback",
		Short: "Restore an explicitly applied low-risk operation from its private rollback bundle",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			recDir := rbRecoveryDir
			if strings.TrimSpace(recDir) == "" {
				recDir = filepath.Dir(bundlePath)
			}
			rec, err := remediation.RollbackWithOptions(bundlePath, remediation.RollbackOptions{
				RecoveryDir:                           recDir,
				SigningKeyDir:                         rbSigningKeyDir,
				TrustStoreDir:                         rbTrustStoreDir,
				TrustedKeyPath:                        rbTrustedKey,
				SuccessorAuthorizationPath:            rbSuccessorAuth,
				AllowEmergencyUnauthenticatedRecovery: rbEmergency,
			})
			if err != nil {
				return failure("ROLLBACK_FAILED", "rollback", bundlePath, err)
			}
			raw, merr := json.MarshalIndent(rec, "", "  ")
			if merr != nil {
				return failure("ROLLBACK_OUTPUT_FAILED", "marshal_output", rbOut, fmt.Errorf("rollback SUCCEEDED on disk (do NOT repeat rollback); failed to encode output: %w; bundle=%s journal=%s", merr, rec.RollbackBundle, rec.JournalPath))
			}
			if werr := write(c, append(raw, '\n'), rbOut); werr != nil {
				return failure("ROLLBACK_OUTPUT_FAILED", "write_output", rbOut, fmt.Errorf("rollback SUCCEEDED on disk (do NOT repeat rollback); failed to write output: %w; bundle=%s journal=%s", werr, rec.RollbackBundle, rec.JournalPath))
			}
			return nil
		},
	}
	rbCmd.Flags().StringVar(&bundlePath, "bundle", "", "path to lasa.remediation-rollback/v1 JSON bundle")
	rbCmd.Flags().StringVar(&rbRecoveryDir, "recovery-dir", "", "optional trusted 0700 recovery directory (defaults to bundle parent directory)")
	rbCmd.Flags().StringVar(&rbSigningKeyDir, "signing-key-dir", "", "required when the journal carries an authenticated evidence envelope")
	rbCmd.Flags().StringVar(&rbTrustStoreDir, "trust-store-dir", "", "optional trust-store directory used to authenticate the prior journal before rollback")
	rbCmd.Flags().StringVar(&rbTrustedKey, "trusted-key", "", "optional trusted public-key JSON used to authenticate the prior journal before rollback")
	rbCmd.Flags().StringVar(&rbSuccessorAuth, "successor-auth", "", "optional signed lasa.remediation-successor-auth/v1 JSON authorizing a rotated signing key to continue rollback")
	rbCmd.Flags().BoolVar(&rbEmergency, "emergency-unauthenticated-recovery", false, "explicit opt-in for unsigned journals only; never downgrades an authenticated journal")
	rbCmd.Flags().StringVar(&rbOut, "output", "", "private atomic JSON destination")
	_ = rbCmd.MarkFlagRequired("bundle")

	c.AddCommand(planCmd, simCmd, applyCmd, verifyCmd, rbCmd)
	return c
}

func reportApplyOutcome(writeFn func([]byte) error, recs []remediation.ExecutionRecord, applyErr error, planPath, outPath, recoveryDir string) error {
	var outErr error
	if len(recs) == 0 {
		outErr = writeFn([]byte("[]\n"))
	} else {
		raw, merr := json.MarshalIndent(recs, "", "  ")
		if merr != nil {
			outErr = fmt.Errorf("marshal execution records: %w", merr)
		} else {
			outErr = writeFn(append(raw, '\n'))
		}
	}
	recoverySummary := summarizeRecoveryArtifacts(recs, recoveryDir)
	mutatedOnDisk := false
	for _, r := range recs {
		if !r.DryRun && (r.State == "mutation_verified" || r.Status == "applied_verified" || r.State == "recovery_required" || r.RollbackBundle != "") {
			mutatedOnDisk = true
			break
		}
	}
	if applyErr != nil {
		if outErr != nil {
			return failure("REMEDIATION_FAILED", "apply", planPath, fmt.Errorf("%w; additionally failed to write execution records (%v); inspect durable recovery records: %s", applyErr, outErr, recoverySummary))
		}
		return failure("REMEDIATION_FAILED", "apply", planPath, applyErr)
	}
	if outErr != nil {
		if mutatedOnDisk {
			return failure("REMEDIATION_OUTPUT_FAILED", "write_output", outPath, fmt.Errorf("remediation mutation SUCCEEDED on disk (do NOT repeat apply); failed to write output: %w; inspect durable recovery records: %s", outErr, recoverySummary))
		}
		return failure("REMEDIATION_OUTPUT_FAILED", "write_output", outPath, fmt.Errorf("remediation execution completed but failed to write output: %w", outErr))
	}
	return nil
}

func summarizeRecoveryArtifacts(recs []remediation.ExecutionRecord, recoveryDir string) string {
	seen := map[string]bool{}
	var parts []string
	for _, r := range recs {
		if r.JournalPath != "" && !seen["journal="+r.JournalPath] {
			seen["journal="+r.JournalPath] = true
			parts = append(parts, "journal="+r.JournalPath)
		}
		if r.RollbackBundle != "" && !seen["bundle="+r.RollbackBundle] {
			seen["bundle="+r.RollbackBundle] = true
			parts = append(parts, "bundle="+r.RollbackBundle)
		}
	}
	if len(parts) == 0 && strings.TrimSpace(recoveryDir) != "" {
		parts = append(parts, "recovery_dir="+recoveryDir)
	}
	if len(parts) == 0 {
		return "(none)"
	}
	return strings.Join(parts, ", ")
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

const maxFIMReassessPaths = 32

// runFIMReassessment executes bounded opt-in post-session targeted filesystem
// reassessment over changed paths strictly within authorizedRoots. It reports
// >32 path truncation, out-of-root rejections, unassessed non-filesystem
// controls, cancellation, time-budget exhaustion, and errors explicitly.
func runFIMReassessment(ctx context.Context, authorizedRoots []string, events []fim.Event, budget time.Duration) *fim.ReassessmentResult {
	cleanAuthRoots := make([]string, 0, len(authorizedRoots))
	for _, r := range authorizedRoots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		abs, err := filepath.Abs(r)
		if err == nil {
			cleanAuthRoots = append(cleanAuthRoots, filepath.Clean(abs))
		} else {
			cleanAuthRoots = append(cleanAuthRoots, filepath.Clean(r))
		}
	}

	var result *fim.ReassessmentResult
	schedRes, rerr := fim.ScheduleReassessment(ctx, events, budget, func(rctx context.Context, domains, controls []string) (string, error) {
		if err := rctx.Err(); err != nil {
			return "", err
		}

		// Filter changed paths strictly within authorized roots (also validating
		// symlink/move resolution so escaped paths are never reassessed).
		seenPaths := map[string]bool{}
		var validPaths []string
		rejectedOutOfScope := 0
		for _, ev := range events {
			if strings.TrimSpace(ev.Path) == "" {
				continue
			}
			cleanPath := filepath.Clean(ev.Path)
			if abs, err := filepath.Abs(cleanPath); err == nil {
				cleanPath = abs
			}
			if !fim.IsWithinAuthorizedRoots(cleanPath, cleanAuthRoots) {
				rejectedOutOfScope++
				continue
			}
			if info, lerr := os.Lstat(cleanPath); lerr == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					rejectedOutOfScope++
					continue
				}
				if resolved, eerr := filepath.EvalSymlinks(cleanPath); eerr == nil {
					if !fim.IsWithinAuthorizedRoots(resolved, cleanAuthRoots) {
						rejectedOutOfScope++
						continue
					}
				}
			}
			if !seenPaths[cleanPath] {
				seenPaths[cleanPath] = true
				validPaths = append(validPaths, cleanPath)
			}
		}
		sort.Strings(validPaths)

		truncated := false
		omitted := 0
		targetRoots := validPaths
		if len(validPaths) > maxFIMReassessPaths {
			truncated = true
			omitted = len(validPaths) - maxFIMReassessPaths
			targetRoots = validPaths[:maxFIMReassessPaths]
		}

		// Partition requested controls: filesystem-only collection can only
		// meaningfully reevaluate LASA-FS-* controls; auth/network/service/ssh/etc.
		// MUST be reported as unassessed!
		wantFS := map[string]bool{}
		var unassessed []string
		for _, cid := range controls {
			if fim.IsFilesystemReassessableControl(cid) {
				wantFS[cid] = true
			} else {
				unassessed = append(unassessed, cid)
			}
		}
		sort.Strings(unassessed)

		var limitations []string
		if len(unassessed) > 0 {
			limitations = append(limitations, fmt.Sprintf("filesystem-only post-session reassessment cannot provide a complete authentication, network, kernel, or service assessment (%d requested control(s) unassessed; run a full lasa scan)", len(unassessed)))
		}
		if truncated {
			limitations = append(limitations, fmt.Sprintf("changed path count (%d) exceeded bounded reassessment cap (%d); %d path(s) omitted", len(validPaths), maxFIMReassessPaths, omitted))
		}
		if rejectedOutOfScope > 0 {
			limitations = append(limitations, fmt.Sprintf("%d event path(s) rejected because they resolved outside authorized --paths roots", rejectedOutOfScope))
		}

		var evalIDs, failIDs, unkIDs []string
		filesCollected := 0
		var collectErr error
		if len(targetRoots) > 0 && len(wantFS) > 0 {
			cfg := config.Config{
				Roots:    targetRoots,
				MaxFiles: 256,
				MaxDepth: 1,
			}
			hostID := domain.Hash("lasa.fim-reassess/v1", strings.Join(cleanAuthRoots, ","))
			batch := (filesystem.Collector{Config: cfg, HostID: hostID}).Collect(rctx)
			filesCollected = len(batch.Files)
			if err := rctx.Err(); err != nil {
				collectErr = err
			} else if !batch.Coverage.Complete && (batch.Coverage.Inconclusive > 0 || len(batch.Diagnostics) > 0) {
				collectErr = fmt.Errorf("filesystem reassessment incomplete (inconclusive=%d diagnostics=%d)", batch.Coverage.Inconclusive, len(batch.Diagnostics))
			}
			snap := domain.Snapshot{
				Host:         domain.Host{ID: hostID, OS: "linux"},
				Platform:     &domain.PlatformInfo{Environment: "native"},
				Files:        batch.Files,
				Observations: batch.Observations,
				Coverage:     []domain.Coverage{batch.Coverage},
			}
			ctrlRes, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "server"})
			for _, cr := range ctrlRes {
				if !wantFS[cr.ID] {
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
		}

		detail := fmt.Sprintf("filesystem-only post-session reassessment over %d/%d in-scope path(s) (%d file(s) collected): evaluated=%d failed=%d unknown=%d unassessed=%d",
			len(targetRoots), len(validPaths), filesCollected, len(evalIDs), len(failIDs), len(unkIDs), len(unassessed))
		result = &fim.ReassessmentResult{
			TriggeredAt:        time.Now().UTC(),
			Scope:              "filesystem_only_targeted_post_session",
			EventCount:         len(events),
			Domains:            domains,
			Controls:           controls,
			EvaluatedIDs:       evalIDs,
			FailedIDs:          failIDs,
			UnknownIDs:         unkIDs,
			UnassessedControls: unassessed,
			AssessedPaths:      len(targetRoots),
			TruncatedPaths:     truncated,
			OmittedPaths:       omitted,
			RejectedOutOfScope: rejectedOutOfScope,
			Limitations:        limitations,
			Detail:             detail,
		}
		return detail, collectErr
	})
	if result == nil {
		cp := schedRes
		result = &cp
	}
	if schedRes.BudgetExhausted || errors.Is(rerr, context.DeadlineExceeded) {
		result.BudgetExhausted = true
	}
	if schedRes.Cancelled || errors.Is(rerr, context.Canceled) {
		result.Cancelled = true
	}
	if rerr != nil {
		result.Error = rerr.Error()
	}
	return result
}

func monitorCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "monitor",
		Short: "Bounded opt-in file integrity monitoring with targeted post-session reassessment (never enabled during ordinary scans)",
	}
	var paths []string
	var duration, coalesce time.Duration
	var maxEvents, maxWatches int
	var recursive, sameDevice, reassess bool
	var checkpointPath, output string
	fimCmd := &cobra.Command{
		Use:     "fim",
		Short:   "Bounded opt-in Linux inotify file integrity monitoring with targeted post-session filesystem reassessment",
		Long:    "Runs a time-bounded, opt-in Linux inotify monitoring session (not a persistent background daemon) with optional read-only post-session filesystem reassessment restricted strictly to authorized --paths roots.",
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
			// Bounded opt-in post-session targeted filesystem reassessment (read-only; strictly within --paths).
			if reassess && len(sum.Events) > 0 {
				sum.Reassessment = runFIMReassessment(c.Context(), paths, sum.Events, 10*time.Second)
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
