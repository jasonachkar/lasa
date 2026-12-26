package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

func reassessCommand() *cobra.Command {
	var fromPath, outPath, controlsCSV, profile string
	var onlyUnknown bool
	cmd := &cobra.Command{
		Use:   "reassess",
		Short: "Re-evaluate targeted or UNKNOWN controls and merge fresh evidence into a report",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if fromPath == "" {
				return failure("CONFIG_INVALID", "reassess", "--from", fmt.Errorf("--from <report.json> is required"))
			}
			fi, err := os.Lstat(fromPath)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() > report.MaxInput {
				return failure("CONFIG_INVALID", "reassess", fromPath, fmt.Errorf("invalid report file"))
			}
			raw, err := os.ReadFile(fromPath) // #nosec G304 -- explicitly supplied by user via --from
			if err != nil {
				return err
			}
			prev, err := report.Decode(raw)
			if err != nil {
				return err
			}
			var ids []string
			if strings.TrimSpace(controlsCSV) != "" {
				for _, part := range strings.Split(controlsCSV, ",") {
					if p := strings.TrimSpace(part); p != "" {
						ids = append(ids, p)
					}
				}
			}
			cfg := config.Default()
			if profile != "" {
				cfg.Profile = profile
			}
			eng, err := prepare(&cfg, "")
			if err != nil {
				return err
			}
			res, err := application.ReassessControls(c.Context(), prev, eng, cfg, application.ReassessOptions{
				OnlyUnknown: onlyUnknown,
				ControlIDs:  ids,
				Profile:     profile,
			})
			if err != nil {
				return err
			}
			encoded, err := report.Render(res.Snapshot, "json")
			if err != nil {
				return err
			}
			if outPath != "" {
				if err := os.WriteFile(outPath, encoded, 0o600); err != nil {
					return err
				}
			}
			msg := fmt.Sprintf("Targeted reassessment complete: targeted=%d resolved=%d changed=%d\n", res.TargetedCount, res.ResolvedCount, len(res.ChangedIDs))
			return write(c, []byte(msg), "")
		},
	}
	cmd.Flags().StringVar(&fromPath, "from", "", "existing LASA JSON report path")
	cmd.Flags().StringVar(&outPath, "output", "", "destination path for merged JSON report")
	cmd.Flags().BoolVar(&onlyUnknown, "only-unknown", true, "reassess all UNKNOWN controls")
	cmd.Flags().StringVar(&controlsCSV, "controls", "", "comma-separated specific control IDs to reassess")
	cmd.Flags().StringVar(&profile, "profile", "", "optional scan profile override")
	return cmd
}
