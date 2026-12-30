package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/deviceprovider"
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
	var includeTopology bool
	root.PersistentFlags().BoolVar(&includeTopology, "include-topology", false, "include enrolled asset IDs in local fleet views")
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
			view := fleetStatus(st, fleetDetail(c, format, includeTopology), time.Now().UTC())
			if format == "json" {
				return writeFleetJSON(c, view)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Fleet devices: %d | Drift events: %d | Local export enabled: %t\n", len(st.Devices), len(st.Drift), st.SyncEnabled)
			for _, d := range view.Devices {
				fmt.Fprintf(&sb, "  %-24s class=%-18s status=%-9s provider=%s verdict=%s open=%d critical=%d stale=%t\n", report.Safe(d.AssetID), d.Class, d.Status, d.ProviderID, d.LastVerdict, d.OpenControls, d.CriticalControls, d.Stale)
			}
			return write(c, []byte(sb.String()), "")
		},
	}

	var assetID, classStr, scope, tokenEnv, schedule, identityKey, providerID, origin, credentialEnv, usernameEnv, privacyEnv, siteID, importPath string
	var cidrs []string
	var ttlHours int
	var invitationPath string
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
			key, err := enrollmentKey(identityKey)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet enroll", "--identity-key", err)
			}
			var invitation string
			if invitationPath != "" {
				invitation, err = fleet.ReadInvitation(invitationPath)
				if err != nil {
					return failure("CONFIG_INVALID", "fleet enroll", "--invitation", err)
				}
			}
			if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
				if err := st.Register(assetID, class, scope, tok, schedule, time.Duration(ttlHours)*time.Hour, time.Now().UTC(), key, invitation); err != nil {
					return err
				}
				if providerID != "" || origin != "" || importPath != "" || privacyEnv != "" || siteID != "" || credentialEnv != "" || usernameEnv != "" || len(cidrs) > 0 {
					return st.BindProvider(assetID, providerID, deviceprovider.Target{Origin: origin, CredentialEnv: credentialEnv, UsernameEnv: usernameEnv, PrivacyEnv: privacyEnv, ImportPath: importPath, AllowedCIDRs: cidrs, SiteID: siteID})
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
	enrollCmd.Flags().StringVar(&schedule, "schedule", "", "per-device assessment interval (inherits the fleet schedule by default)")
	enrollCmd.Flags().IntVar(&ttlHours, "ttl-hours", 720, "credential expiration window in hours")
	enrollCmd.Flags().StringVar(&invitationPath, "invitation", "", "one-time invitation file created by fleet issue")
	enrollCmd.Flags().StringVar(&identityKey, "identity-key", "", "path to the enrolled host Ed25519 public key record")
	enrollCmd.Flags().StringVar(&providerID, "provider", "", "authorized read-only provider ID")
	enrollCmd.Flags().StringVar(&origin, "origin", "", "authorized management origin")
	enrollCmd.Flags().StringSliceVar(&cidrs, "cidr", nil, "authorized destination CIDR")
	enrollCmd.Flags().StringVar(&credentialEnv, "credential-env", "", "environment variable containing the provider credential")
	enrollCmd.Flags().StringVar(&usernameEnv, "username-env", "", "environment variable containing the provider username")
	enrollCmd.Flags().StringVar(&siteID, "unifi-site", "", "authorize configuration reads for one UniFi site UUID")
	enrollCmd.Flags().StringVar(&privacyEnv, "privacy-env", "", "environment variable for the SNMPv3 privacy passphrase")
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
			if err := fleet.AcceptReport(c.Context(), statePath, assetID, tok, nonce, reportPath); err != nil {
				return failure("CONFIG_INVALID", "fleet assess", "--report", err)
			}
			return write(c, []byte(fmt.Sprintf("Accepted authenticated report for %s.\n", report.Safe(assetID))), "")
		},
	}
	assessCmd.Flags().StringVar(&assetID, "asset", "", "enrolled asset ID")
	assessCmd.Flags().StringVar(&reportPath, "report", "", "local LASA report path")
	assessCmd.Flags().StringVar(&nonce, "nonce", "", "one-time report nonce")
	assessCmd.Flags().StringVar(&submitTokenEnv, "token-env", "LASA_ENROLL_TOKEN", "environment variable containing enrollment token")

	scheduleCmd := fleetScheduleCommand(&statePath)
	var loop bool
	var loopInterval time.Duration
	var secureObsCLI string
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run queued fleet assessments without resolving offline findings",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if loop && (loopInterval < time.Minute || loopInterval > 24*time.Hour) {
				return failure("CONFIG_INVALID", "fleet run", "--interval", fmt.Errorf("choose an interval between 1m and 24h"))
			}
			for {
				if err := fleet.RunCycle(c.Context(), statePath); err != nil {
					return failure("CONFIG_INVALID", "fleet run", "--state", err)
				}
				// A failed upload is recorded and retried on the next cycle; it must
				// not stop local assessment.
				if st, err := fleet.Load(statePath); err == nil && st.SyncEnabled && st.Sync.Auto {
					if err := uploadFleet(c.Context(), statePath, secureObsCLI, st.Sync); err != nil {
						c.PrintErrln("SecureObs sync failed and will be retried:", err)
					}
				}
				if !loop {
					return write(c, []byte("Fleet run completed. Check fleet history and fleet doctor for evidence gaps.\n"), "")
				}
				st, err := fleet.Load(statePath)
				if err != nil {
					return failure("CONFIG_INVALID", "fleet run", "--state", err)
				}
				delay := st.NextDelay(time.Now().UTC(), loopInterval)
				timer := time.NewTimer(delay)
				select {
				case <-c.Context().Done():
					timer.Stop()
					return c.Context().Err()
				case <-timer.C:
				}
			}
		},
	}
	runCmd.Flags().StringVar(&secureObsCLI, "secureobs-cli", "", "absolute path of the SecureObs CLI used for automatic sync")
	runCmd.Flags().BoolVar(&loop, "loop", false, "keep scheduling and running assessments until canceled")
	runCmd.Flags().DurationVar(&loopInterval, "interval", 15*time.Minute, "maximum idle delay between fleet checks (1m to 24h)")

	readView := func(name, description string) *cobra.Command {
		return &cobra.Command{Use: name, Short: description, Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFleetFormat(); err != nil {
				return failure("CONFIG_INVALID", "fleet "+name, "--format", err)
			}
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet "+name, statePath, err)
			}
			return renderFleetView(c, st, name, format, fleetDetail(c, format, includeTopology), time.Now().UTC())
		}}
	}
	historyCmd := readView("history", "Show current and archived assessment jobs and accepted reports")
	driftCmd := readView("drift", "Show fleet posture and enrollment changes")
	doctorCmd := readView("doctor", "Report credential, freshness and availability diagnostics")
	var syncOutput string
	var syncEnable, syncDisable, upload, auto, register bool
	var projectID, environment string
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Upload or save the redacted fleet report for SecureObs",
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
				if pathWithinDir(filepath.Dir(statePath), syncOutput) {
					return failure("CONFIG_INVALID", "fleet sync", "--output", fmt.Errorf("keep exports outside the private fleet state directory"))
				}
				raw, err := report.RenderSecureObsNetworkJSON(fleetEnvironment(st, time.Now().UTC()), false)
				if err != nil {
					return failure("RENDER_FAILED", "fleet sync", syncOutput, err)
				}
				if err := storage.Atomic(syncOutput, raw); err != nil {
					return failure("OUTPUT_WRITE_FAILED", "fleet sync", syncOutput, err)
				}
			}
			if upload {
				to := st.Sync
				flags := c.Flags()
				if flags.Changed("project-id") {
					to.ProjectID = projectID
				}
				if flags.Changed("environment") {
					to.Environment = environment
				}
				if flags.Changed("register-asset") {
					to.RegisterAsset = register
				}
				if flags.Changed("auto") {
					to.Auto = auto
				}
				if err := uploadFleet(c.Context(), statePath, secureObsCLI, to); err != nil {
					return failure("SYNC_FAILED", "fleet sync", "--upload", err)
				}
				return write(c, []byte("Uploaded the redacted fleet report to SecureObs.\n"), "")
			}
			msg := "SecureObs synchronization is enabled. Pass --upload to send the redacted report, or --output to save it."
			if syncOutput != "" {
				msg = "Saved a redacted report locally. No data was uploaded."
			}
			msg += " Uploading needs a SecureObs credential: `secureobs auth login` or SECUREOBS_API_KEY."
			if st.Sync.LastError != "" {
				msg += " Last upload failed: " + st.Sync.LastError
			} else if !st.Sync.LastUploadAt.IsZero() {
				msg += " Last upload: " + st.Sync.LastUploadAt.Format(time.RFC3339) + "."
			}
			return write(c, []byte(msg+"\n"), "")
		},
	}
	syncCmd.Flags().BoolVar(&upload, "upload", false, "upload the redacted report with the SecureObs CLI (secureobs)")
	syncCmd.Flags().BoolVar(&auto, "auto", false, "with --upload, also upload after every `fleet run` cycle")
	syncCmd.Flags().StringVar(&projectID, "project-id", "", "SecureObs destination project ID (default: the CLI's selected project)")
	syncCmd.Flags().StringVar(&environment, "environment", "", "environment label for the SecureObs asset")
	syncCmd.Flags().BoolVar(&register, "register-asset", false, "map this fleet to the project on its first upload")
	syncCmd.Flags().StringVar(&secureObsCLI, "secureobs-cli", "", "absolute path of the SecureObs CLI (default: found on PATH)")
	syncCmd.Flags().StringVar(&syncOutput, "output", "", "write a redacted SecureObs network export")
	syncCmd.Flags().BoolVar(&syncEnable, "enable", false, "opt in to local SecureObs export preparation")
	syncCmd.Flags().BoolVar(&syncDisable, "disable", false, "keep fleet assessment local")

	root.AddCommand(fleetIssueCommand(&statePath), statusCmd, enrollCmd, revokeCmd, rotateCmd, initCmd, listCmd, assessCmd, scheduleCmd, runCmd, historyCmd, driftCmd, doctorCmd, syncCmd)
	return root
}

// uploadFleet sends the redacted fleet report and records the outcome.
func uploadFleet(ctx context.Context, statePath, executable string, to fleet.SyncSettings) error {
	cli, err := fleet.FindSecureObsCLI(executable)
	if err != nil {
		return err
	}
	st, err := fleet.Load(statePath)
	if err != nil {
		return err
	}
	raw, err := report.RenderSecureObsNetworkJSON(fleetEnvironment(st, time.Now().UTC()), false)
	if err != nil {
		return err
	}
	// The upload runs outside the registry lock.
	uploadErr := fleet.Uploader{Executable: cli}.Upload(ctx, raw, to)
	to.LastAttemptAt, to.LastError = time.Now().UTC(), ""
	if uploadErr != nil {
		to.LastError = uploadErr.Error()
	} else {
		to.LastUploadAt, to.RegisterAsset = to.LastAttemptAt, false
	}
	if err := fleet.Update(ctx, statePath, func(current *fleet.State) error {
		current.Sync = to
		return nil
	}); err != nil {
		return err
	}
	return uploadErr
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
		a := netsec.FleetMember(dev.AssetID, dev.Class, dev.LastAssessedAt, dev.ExpiresAt)
		if dev.Status == "revoked" {
			a.Enrollment = netsec.EnrollmentRevoked
		}
		a.LastObserved = dev.LastAssessedAt
		env.Assets = append(env.Assets, a)
	}
	env.InventorySummary = netsec.SummarizeInventory(env.Assets, netsec.DefaultEvidenceAge, now)
	env.CrossAssetResults = netsec.EvaluateCrossAssetControls(env)
	return env
}
