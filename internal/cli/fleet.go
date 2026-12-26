package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/fleet"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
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

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show enrolled/revoked fleet devices, freshness, and drift events",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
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

	var assetID, classStr, scope, tokenEnv, schedule string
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
			if err := fleet.Update(c.Context(), statePath, func(st *fleet.State) error {
				return st.Enroll(assetID, netsec.AssetClass(classStr), scope, tok, schedule, time.Duration(ttlHours)*time.Hour, time.Now().UTC())
			}); err != nil {
				return failure("CONFIG_INVALID", "fleet enroll", "--state", err)
			}
			return write(c, []byte(fmt.Sprintf("Enrolled %s under scope %s (token stored as SHA-256 fingerprint only).\n", report.Safe(assetID), report.Safe(scope))), "")
		},
	}
	enrollCmd.Flags().StringVar(&assetID, "asset", "", "stable asset ID")
	enrollCmd.Flags().StringVar(&classStr, "class", string(netsec.AssetLinuxServer), "asset class")
	enrollCmd.Flags().StringVar(&scope, "scope", "", "explicit organizational authorization scope")
	enrollCmd.Flags().StringVar(&tokenEnv, "token-env", "LASA_ENROLL_TOKEN", "environment variable containing enrollment token (never passed on CLI argv)")
	enrollCmd.Flags().StringVar(&schedule, "schedule", "24h", "desired assessment schedule hint")
	enrollCmd.Flags().IntVar(&ttlHours, "ttl-hours", 720, "credential expiration window in hours")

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
	runCmd := simpleFleetCmd("run", "Run queued fleet assessments without resolving offline findings", &statePath, func(c *cobra.Command, st *fleet.State) error {
		now := time.Now().UTC()
		st.ScheduleDue(now)
		st.RunQueued(c.Context(), now)
		return nil
	})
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
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Synchronize fleet results with SecureObs when configured",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet sync", statePath, err)
			}
			if !st.SyncEnabled {
				return write(c, []byte("SecureObs synchronization is disabled. LASA fleet assessment remains fully local.\n"), "")
			}
			return write(c, []byte("SecureObs synchronization is configured locally, but no live SecureObs credential is available in this environment.\n"), "")
		},
	}

	root.AddCommand(statusCmd, enrollCmd, revokeCmd, initCmd, listCmd, assessCmd, scheduleCmd, runCmd, historyCmd, driftCmd, doctorCmd, syncCmd)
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
