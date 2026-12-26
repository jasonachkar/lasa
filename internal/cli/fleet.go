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
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet enroll", statePath, err)
			}
			if err := st.Enroll(assetID, netsec.AssetClass(classStr), scope, tok, schedule, time.Duration(ttlHours)*time.Hour, time.Now().UTC()); err != nil {
				return failure("CONFIG_INVALID", "fleet enroll", assetID, err)
			}
			if err := fleet.Save(statePath, st); err != nil {
				return err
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
			st, err := fleet.Load(statePath)
			if err != nil {
				return failure("CONFIG_INVALID", "fleet revoke", statePath, err)
			}
			if err := st.Revoke(assetID, time.Now().UTC()); err != nil {
				return failure("CONFIG_INVALID", "fleet revoke", assetID, err)
			}
			if err := fleet.Save(statePath, st); err != nil {
				return err
			}
			return write(c, []byte(fmt.Sprintf("Revoked %s.\n", report.Safe(assetID))), "")
		},
	}
	revokeCmd.Flags().StringVar(&assetID, "asset", "", "stable asset ID to revoke")

	root.AddCommand(statusCmd, enrollCmd, revokeCmd)
	return root
}
