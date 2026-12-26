package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/deviceprovider"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/fleet"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
	"github.com/spf13/cobra"
)

func defaultFleetStatePath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".lasa/fleet-state.json"
	}
	return filepath.Join(home, ".local", "state", "lasa", "fleet-state.json")
}

func fleetCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "fleet",
		Short: "Explicitly opt-in fleet enrollment, revocation, drift, and status management",
		Long:  "Manages explicitly enrolled devices and read-only authorized integrations. Never auto-enrolls discovered neighbors, never stores plaintext tokens, and never deploys remotely.",
	}
	var statePath, format string
	root.PersistentFlags().StringVar(&statePath, "state", defaultFleetStatePath(), "path to private (0600) fleet state JSON")
	root.PersistentFlags().StringVar(&format, "format", "terminal", "terminal or json")

	requireFleetFormat := func() error {
		if format != "terminal" && format != "json" {
			return fmt.Errorf("unsupported format %q; choose terminal or json", format)
		}
		return nil
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show enrolled/revoked fleet devices, freshness, and drift events",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFleetFormat(); err != nil {
				return failure("CONFIG_INVALID", "fleet status", "--format", err)
			}
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet status", statePath, err)
			}
			if format == "json" {
				raw, err := json.MarshalIndent(st, "", "  ")
				if err != nil {
					return err
				}
				return write(c, raw, "")
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Fleet devices: %d | Drift events: %d | Sync enabled: %t\n", len(st.Devices), len(st.Drift), st.SyncEnabled)
			for _, d := range st.Devices {
				fmt.Fprintf(&sb, "  %-24s class=%-18s status=%-9s scope=%s verdict=%s\n", report.Safe(d.AssetID), d.Class, d.Status, report.Safe(d.Scope), d.LastVerdict)
			}
			return write(c, []byte(sb.String()), "")
		},
	}

	var assetID, classStr, scope, tokenEnv, schedule, identityKey, providerID, origin, credentialEnv, usernameEnv, importPath string
	var cidrs []string
	var ttlHours int
	enrollCmd := &cobra.Command{
		Use:   "enroll",
		Short: "Explicitly enroll an authorized device using a token from an environment variable",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			tok := ""
			if tokenEnv != "" {
				tok = os.Getenv(tokenEnv)
			}
			if ttlHours < 1 || ttlHours > 24*366 {
				return failure("CONFIG_INVALID", "fleet enroll", "--ttl-hours", fmt.Errorf("choose 1 to 8784 hours"))
			}
			class := netsec.AssetClass(classStr)
			if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
				if err := st.Enroll(assetID, class, scope, tok, schedule, time.Duration(ttlHours)*time.Hour, time.Now().UTC()); err != nil {
					return err
				}
				if identityKey != "" {
					raw, err := storage.Read(identityKey, 1<<16)
					if err != nil {
						return fmt.Errorf("identity public key is unreadable")
					}
					rec, err := evidence.ParsePublicKeyRecord(raw)
					if err != nil {
						return err
					}
					if err := st.BindIdentity(assetID, rec); err != nil {
						return err
					}
				} else if class == netsec.AssetLinuxServer || class == netsec.AssetLinuxWorkstation || class == netsec.AssetWindowsServer || class == netsec.AssetWindowsWorkstation || class == netsec.AssetMacOSWorkstation {
					return fmt.Errorf("host enrollment requires --identity-key with the host Ed25519 public key")
				}
				if providerID != "" || origin != "" || importPath != "" {
					return st.BindIntegration(assetID, providerID, origin, credentialEnv, usernameEnv, importPath, cidrs)
				}
				return nil
			}); err != nil {
				return failure("CONFIG_INVALID", "fleet enroll", "--state", err)
			}
			return write(c, []byte(fmt.Sprintf("Enrolled %s under scope %s. Token fingerprint and public identity are stored; plaintext secrets are not.\n", report.Safe(assetID), report.Safe(scope))), "")
		},
	}
	enrollCmd.Flags().StringVar(&assetID, "asset", "", "stable asset ID")
	enrollCmd.Flags().StringVar(&classStr, "class", string(netsec.AssetLinuxServer), "asset class")
	enrollCmd.Flags().StringVar(&scope, "scope", "", "explicit organizational authorization scope")
	enrollCmd.Flags().StringVar(&tokenEnv, "token-env", "LASA_ENROLL_TOKEN", "environment variable containing enrollment token (never passed on CLI argv)")
	enrollCmd.Flags().StringVar(&schedule, "schedule", "24h", "desired assessment schedule hint")
	enrollCmd.Flags().IntVar(&ttlHours, "ttl-hours", 720, "credential expiration window in hours")
	enrollCmd.Flags().StringVar(&identityKey, "identity-key", "", "path to the enrolled host Ed25519 public key record")
	enrollCmd.Flags().StringVar(&providerID, "provider", "", "authorized read-only provider ID")
	enrollCmd.Flags().StringVar(&origin, "origin", "", "authorized management origin")
	enrollCmd.Flags().StringSliceVar(&cidrs, "cidr", nil, "authorized destination CIDR")
	enrollCmd.Flags().StringVar(&credentialEnv, "credential-env", "", "environment variable containing the provider credential")
	enrollCmd.Flags().StringVar(&usernameEnv, "username-env", "", "environment variable containing the provider username")
	enrollCmd.Flags().StringVar(&importPath, "import", "", "authorized offline evidence path")

	revokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: "Immediately revoke an enrolled device",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
				return st.Revoke(assetID, time.Now().UTC())
			}); err != nil {
				return failure("CONFIG_INVALID", "fleet revoke", "--state", err)
			}
			return write(c, []byte(fmt.Sprintf("Revoked %s.\n", report.Safe(assetID))), "")
		},
	}
	revokeCmd.Flags().StringVar(&assetID, "asset", "", "stable asset ID to revoke")

	var rotateTokenEnv string
	rotateCmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate an enrolled device credential fingerprint",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			tok := os.Getenv(rotateTokenEnv)
			if strings.TrimSpace(tok) == "" {
				return failure("CONFIG_INVALID", "fleet rotate", "--token-env", fmt.Errorf("replacement enrollment token is empty"))
			}
			if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
				return st.Rotate(assetID, tok, time.Now().UTC())
			}); err != nil {
				return failure("CONFIG_INVALID", "fleet rotate", "--state", err)
			}
			return write(c, []byte(fmt.Sprintf("Rotated credential for %s.\n", report.Safe(assetID))), "")
		},
	}
	rotateCmd.Flags().StringVar(&assetID, "asset", "", "enrolled asset ID")
	rotateCmd.Flags().StringVar(&rotateTokenEnv, "token-env", "LASA_ENROLL_TOKEN", "environment variable containing the replacement enrollment token")

	var initScope string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create a private local fleet registry",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := fleet.Init(c.Context(), statePath, initScope, time.Now().UTC()); err != nil {
				return failure("CONFIG_INVALID", "fleet init", "--state", err)
			}
			return write(c, []byte("Initialized local fleet registry.\n"), "")
		},
	}
	initCmd.Flags().StringVar(&initScope, "scope", "", "organization scope")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List enrolled and revoked fleet devices",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return statusCmd.RunE(c, nil)
		},
	}

	var reportPath, nonce, submitTokenEnv string
	assessCmd := &cobra.Command{
		Use:   "assess",
		Short: "Accept an authenticated enrolled host report",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			tok := os.Getenv(submitTokenEnv)
			if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
				return st.SubmitReport(assetID, tok, nonce, reportPath, time.Now().UTC())
			}); err != nil {
				return failure("CONFIG_INVALID", "fleet assess", "--report", err)
			}
			return write(c, []byte(fmt.Sprintf("Accepted authenticated report for %s.\n", report.Safe(assetID))), "")
		},
	}
	assessCmd.Flags().StringVar(&assetID, "asset", "", "enrolled asset ID")
	assessCmd.Flags().StringVar(&reportPath, "report", "", "local LASA report path")
	assessCmd.Flags().StringVar(&nonce, "nonce", "", "one-time report nonce")
	assessCmd.Flags().StringVar(&submitTokenEnv, "token-env", "LASA_ENROLL_TOKEN", "environment variable containing enrollment token")

	scheduleCmd := simpleFleetCmd("schedule", "Queue due fleet assessments", &statePath, func(c *cobra.Command, st *fleet.State) error {
		st.ScheduleDue(time.Now().UTC())
		return nil
	})
	var loop bool
	var loopInterval time.Duration
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run queued fleet assessments without resolving offline findings",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			runOnce := func() error {
				now := time.Now().UTC()
				if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
					st.ScheduleDue(now)
					st.RunQueued(c.Context(), now)
					return nil
				}); err != nil {
					return err
				}
				st, err := fleet.Load(statePath)
				if err != nil {
					return err
				}
				type outcome struct {
					id      string
					verdict string
					err     error
				}
				var results []outcome
				for _, job := range st.Jobs {
					if job.Status != "awaiting_collection" {
						continue
					}
					dev := fleetDevice(st, job.AssetID)
					if dev == nil {
						continue
					}
					verdict, collectErr := collectEnrolledDevice(c.Context(), *dev)
					results = append(results, outcome{id: dev.AssetID, verdict: verdict, err: collectErr})
				}
				return fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
					for _, res := range results {
						if res.err != nil {
							_ = st.MarkUnavailable(res.id, "authorized collection failed", time.Now().UTC())
							continue
						}
						verdict := res.verdict
						if verdict == "" {
							verdict = "INCONCLUSIVE"
						}
						_ = st.RecordAssessment(res.id, verdict, time.Now().UTC())
						st.CompleteAwaiting(res.id)
					}
					return nil
				})
			}
			if err := runOnce(); err != nil {
				return failure("CONFIG_INVALID", "fleet run", "--state", err)
			}
			if !loop {
				return write(c, []byte("Fleet run completed.\n"), "")
			}
			if loopInterval < time.Minute {
				return failure("CONFIG_INVALID", "fleet run", "--interval", fmt.Errorf("loop interval must be at least 1m"))
			}
			ticker := time.NewTicker(loopInterval)
			defer ticker.Stop()
			for {
				select {
				case <-c.Context().Done():
					return c.Context().Err()
				case <-ticker.C:
					if err := runOnce(); err != nil {
						return failure("CONFIG_INVALID", "fleet run", "--state", err)
					}
				}
			}
		},
	}
	runCmd.Flags().BoolVar(&loop, "loop", false, "keep scheduling and running assessments until canceled")
	runCmd.Flags().DurationVar(&loopInterval, "interval", 15*time.Minute, "delay between looped fleet runs")

	historyCmd := &cobra.Command{
		Use:   "history",
		Short: "Show fleet assessment jobs and accepted reports",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet history", statePath, err)
			}
			var sb strings.Builder
			for _, j := range st.Jobs {
				fmt.Fprintf(&sb, "%s %s %s %s\n", j.UpdatedAt.Format(time.RFC3339), report.Safe(j.AssetID), j.Kind, j.Status)
			}
			return write(c, []byte(sb.String()), "")
		},
	}
	driftCmd := &cobra.Command{
		Use:   "drift",
		Short: "Show fleet posture and enrollment drift events",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet drift", statePath, err)
			}
			var sb strings.Builder
			for _, e := range st.Drift {
				fmt.Fprintf(&sb, "%s %s %s %s\n", e.At.Format(time.RFC3339), report.Safe(e.AssetID), e.Kind, e.Detail)
			}
			return write(c, []byte(sb.String()), "")
		},
	}
	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Report fleet credential, freshness, and availability diagnostics",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet doctor", statePath, err)
			}
			return write(c, []byte(strings.Join(st.Doctor(time.Now().UTC()), "\n")+"\n"), "")
		},
	}
	var syncOutput string
	var syncEnable, syncDisable bool
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Prepare a redacted fleet export for authorized SecureObs ingestion",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if syncEnable && syncDisable {
				return failure("CONFIG_INVALID", "fleet sync", "--enable", fmt.Errorf("choose --enable or --disable"))
			}
			if syncEnable || syncDisable {
				if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
					st.SyncEnabled = syncEnable
					return nil
				}); err != nil {
					return failure("CONFIG_INVALID", "fleet sync", statePath, err)
				}
			}
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet sync", statePath, err)
			}
			if !st.SyncEnabled {
				return write(c, []byte("SecureObs synchronization is disabled. LASA fleet assessment remains fully local.\n"), "")
			}
			if syncOutput != "" {
				raw, err := report.RenderSecureObsNetworkJSON(fleetEnvironment(st, time.Now().UTC()), false)
				if err != nil {
					return failure("RENDER_FAILED", "fleet sync", syncOutput, err)
				}
				if err := storage.Atomic(syncOutput, raw); err != nil {
					return failure("OUTPUT_WRITE_FAILED", "fleet sync", syncOutput, err)
				}
			}
			msg := "SecureObs synchronization is enabled. LASA wrote a local redacted export and did not upload it."
			if strings.TrimSpace(os.Getenv("SECUREOBS_TOKEN")) == "" {
				msg = "SecureObs synchronization is enabled, but the SecureObs credential is missing. LASA wrote a local redacted export and did not upload it."
			} else {
				msg = "SecureObs synchronization is enabled and a credential is present. LASA wrote a local redacted export and did not upload it. Transfer the export with an authorized SecureObs ingestion path."
			}
			if syncOutput == "" {
				msg += " Pass --output to persist the export."
			}
			return write(c, []byte(msg+"\n"), "")
		},
	}
	syncCmd.Flags().StringVar(&syncOutput, "output", "", "write a redacted SecureObs network export")
	syncCmd.Flags().BoolVar(&syncEnable, "enable", false, "opt in to local SecureObs export preparation")
	syncCmd.Flags().BoolVar(&syncDisable, "disable", false, "keep fleet assessment local")

	root.AddCommand(statusCmd, enrollCmd, revokeCmd, rotateCmd, initCmd, listCmd, assessCmd, scheduleCmd, runCmd, historyCmd, driftCmd, doctorCmd, syncCmd)
	return root
}

func simpleFleetCmd(use, short string, statePath *string, mutate func(*cobra.Command, *fleet.State) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := fleet.Update(c.Context(), *statePath, func(st *fleet.State) error {
				return mutate(c, st)
			}); err != nil {
				return failure("CONFIG_INVALID", "fleet "+use, "--state", err)
			}
			return write(c, []byte("Fleet "+use+" completed.\n"), "")
		},
	}
}

func fleetEnvironment(st fleet.State, now time.Time) netsec.Environment {
	env := netsec.Environment{
		Schema:      netsec.NetworkReportSchema,
		Mode:        netsec.ModeAuthorizedFleet,
		GeneratedAt: now,
		Scope:       st.OrganizationScope,
	}
	for _, dev := range st.Devices {
		enrollment := netsec.EnrollmentEnrolled
		if dev.Status == "revoked" {
			enrollment = netsec.EnrollmentRevoked
		}
		env.Assets = append(env.Assets, netsec.Asset{
			ID:                  dev.AssetID,
			Class:               dev.Class,
			ClassificationState: netsec.ClassUnknown,
			Enrollment:          enrollment,
			EvidenceSource:      "enrolled_fleet_registry",
			LastObserved:        now,
			LastAssessed:        dev.LastAssessedAt,
		})
	}
	env.InventorySummary = netsec.SummarizeInventory(env.Assets, 72*time.Hour, now)
	return env
}

func fleetDevice(st fleet.State, assetID string) *fleet.EnrolledDevice {
	for i := range st.Devices {
		if st.Devices[i].AssetID == assetID {
			return &st.Devices[i]
		}
	}
	return nil
}

func collectEnrolledDevice(ctx context.Context, dev fleet.EnrolledDevice) (string, error) {
	if strings.TrimSpace(dev.ProviderID) == "" {
		return "", fmt.Errorf("no authorized provider configured")
	}
	var provider deviceprovider.Provider
	for _, p := range deviceprovider.Registry() {
		if p.ID() == dev.ProviderID {
			provider = p
			break
		}
	}
	if provider == nil {
		return "", fmt.Errorf("unknown provider %q", dev.ProviderID)
	}
	target := deviceprovider.Target{
		AssetID:       dev.AssetID,
		Class:         dev.Class,
		Scope:         dev.Scope,
		Origin:        dev.Origin,
		AllowedCIDRs:  dev.AllowedCIDRs,
		CredentialEnv: dev.CredentialEnv,
		UsernameEnv:   dev.UsernameEnv,
		ImportPath:    dev.ImportPath,
		Authorized:    true,
		ExpiresAt:     dev.ExpiresAt,
	}
	res, err := provider.Collect(ctx, target)
	if err != nil {
		return "", err
	}
	if _, err := provider.Normalize(res); err != nil {
		return "", err
	}
	// Provider evidence remains unverified, so the fleet verdict stays inconclusive
	// until independently authenticated receipts are supplied.
	return "INCONCLUSIVE", nil
}
