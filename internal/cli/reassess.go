package cli

import (
	"fmt"

	"strings"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

func reassessCommand() *cobra.Command {
	var fromPath, outPath, controlsCSV, custom, keyDir string
	cfg := config.Default()
	var onlyUnknown bool
	cmd := &cobra.Command{
		Use:   "reassess",
		Short: "Re-evaluate targeted or UNKNOWN controls and merge fresh evidence into a report",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if fromPath == "" {
				return failure("CONFIG_INVALID", "reassess", "--from", fmt.Errorf("--from <report.json> is required"))
			}
			prev, err := readReport(c, fromPath)
			if err != nil {
				return err
			}
			if c.Flags().Changed("profile") && cfg.Profile != prev.Profile {
				return failure("CONFIG_INVALID", "reassess", "--profile", fmt.Errorf("profile must match the original assessment"))
			}
			var ids []string
			if c.Flags().Changed("controls") {
				for _, part := range strings.Split(controlsCSV, ",") {
					if strings.TrimSpace(part) == "" {
						return failure("CONFIG_INVALID", "reassess", "--controls", fmt.Errorf("empty control ID"))
					}
					ids = append(ids, strings.TrimSpace(part))
				}
				if !c.Flags().Changed("only-unknown") {
					onlyUnknown = false
				}
			}
			if len(ids) == 0 && !onlyUnknown {
				return failure("CONFIG_INVALID", "reassess", "--controls", fmt.Errorf("select control IDs or use --only-unknown"))
			}
			cfg.Profile = prev.Profile
			resolveProfileConfig(c, &cfg)
			if cfg.OfflineRoot != "" {
				return failure("CONFIG_INVALID", "reassess", "--offline-root", fmt.Errorf("reassessment requires a live host"))
			}
			eng, err := prepare(&cfg, custom)
			if err != nil {
				return err
			}
			res, err := application.ReassessControls(c.Context(), prev, eng, cfg, application.ReassessOptions{
				OnlyUnknown: onlyUnknown,
				ControlIDs:  ids,
				Profile:     cfg.Profile,
			})
			if err != nil {
				return err
			}
			integrity := "unsigned"
			if res.TargetedCount == 0 {
				integrity = "unchanged"
			} else if keyDir != "" {
				dir, err := absKeyDir(keyDir)
				if err != nil {
					return err
				}
				if err := attachSignedSnapshotManifest(&res.Snapshot, dir); err != nil {
					return failure("EVIDENCE_SIGN_FAILED", "sign_reassessment", dir, err)
				}
				integrity = "signed endorsement"
			}
			encoded, err := report.Render(res.Snapshot, "json")
			if err != nil {
				return err
			}
			if outPath != "" {
				if _, err := report.Decode(encoded); err != nil {
					return failure("REPORT_INVALID", "reassess", outPath, err)
				}
				if err := write(c, encoded, outPath); err != nil {
					return err
				}
			}
			msg := fmt.Sprintf("Targeted reassessment complete   targeted=%d resolved=%d changed=%d integrity=%s\n", res.TargetedCount, res.ResolvedCount, len(res.ChangedIDs), integrity)
			return write(c, []byte(msg), "")
		},
	}
	cmd.Flags().StringVar(&fromPath, "from", "", "existing LASA JSON report path")
	cmd.Flags().StringVar(&outPath, "output", "", "destination path for merged JSON report")
	cmd.Flags().BoolVar(&onlyUnknown, "only-unknown", true, "include all UNKNOWN controls (implicit only when --controls is omitted)")
	cmd.Flags().StringVar(&controlsCSV, "controls", "", "comma-separated specific control IDs to reassess")
	configFlags(cmd, &cfg)
	cmd.Flags().StringVar(&custom, "rules", "", "original custom rule pack, if used")
	cmd.Flags().StringVar(&keyDir, "signing-key-dir", "", "sign a mixed-time endorsement of the refreshed report")

	return cmd
}
