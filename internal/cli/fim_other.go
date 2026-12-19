//go:build !linux && !darwin && !windows

package cli

import (
	"fmt"
	"runtime"
	"time"

	"github.com/spf13/cobra"
)

func monitorCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "monitor",
		Short: "Bounded opt-in file integrity monitoring (never enabled during ordinary scans)",
	}
	var paths []string
	var duration time.Duration
	var output string
	fimCmd := &cobra.Command{
		Use:   "fim",
		Short: "Bounded opt-in file integrity monitoring",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return failure("HOST_UNSUPPORTED", "watch", runtime.GOOS, fmt.Errorf("native bounded FIM backend is not supported on %s", runtime.GOOS))
		},
	}
	fimCmd.Flags().StringSliceVar(&paths, "paths", nil, "comma-separated directories or files to monitor")
	fimCmd.Flags().DurationVar(&duration, "duration", 10*time.Second, "bounded monitoring duration")
	fimCmd.Flags().StringVar(&output, "output", "", "private atomic JSON destination")
	root.AddCommand(fimCmd)
	return root
}
