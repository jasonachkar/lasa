//go:build darwin

package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/monitor/fim"
	"github.com/spf13/cobra"
)

func monitorCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "monitor",
		Short: "Bounded opt-in file integrity monitoring (never enabled during ordinary scans)",
	}
	var paths []string
	var duration, coalesce time.Duration
	var maxEvents, maxWatches int
	var recursive, sameDevice bool
	var checkpointPath, output string
	fimCmd := &cobra.Command{
		Use:     "fim",
		Short:   "Bounded opt-in macOS kqueue file integrity monitoring",
		Long:    "Runs a time-bounded, opt-in macOS kqueue (EVFILT_VNODE) monitoring session using O_EVTONLY|O_NOFOLLOW descriptors (not a persistent background daemon).",
		Example: "  lasa monitor fim --paths /etc/ssh,/Library/LaunchDaemons --recursive --duration 30s --checkpoint /var/tmp/lasa-fim.cp --output fim.json",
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
			raw, merr := json.MarshalIndent(sum, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, raw, output)
		},
	}
	fimCmd.Flags().StringSliceVar(&paths, "paths", nil, "comma-separated directories or files to monitor via kqueue")
	fimCmd.Flags().DurationVar(&duration, "duration", 10*time.Second, "bounded monitoring duration (e.g., 10s, 5m)")
	fimCmd.Flags().BoolVar(&recursive, "recursive", true, "recursively watch subdirectories and dynamically watch newly created directories")
	fimCmd.Flags().BoolVar(&sameDevice, "same-device", true, "do not cross volume boundaries when recursing")
	fimCmd.Flags().IntVar(&maxWatches, "max-watches", fim.DefaultMaxWatches, "maximum kqueue vnode watch descriptors before reporting coverage gap")
	fimCmd.Flags().IntVar(&maxEvents, "max-events", fim.DefaultMaxEvents, "maximum recorded FIM events before flagging backpressure gap")
	fimCmd.Flags().DurationVar(&coalesce, "coalesce", 0, "optional debounce window to coalesce burst writes to the same path")
	fimCmd.Flags().StringVar(&checkpointPath, "checkpoint", "", "optional persistent private checkpoint path for restart recovery")
	fimCmd.Flags().StringVar(&output, "output", "", "private atomic JSON destination")
	root.AddCommand(fimCmd)
	return root
}
