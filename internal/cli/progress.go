package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/spf13/cobra"
)

func scanProgress(c *cobra.Command, format, output string) (func(application.ScanPhase), func()) {
	mode, _ := c.Flags().GetString("diagnostics-format")
	stderr := c.ErrOrStderr()
	_, stderrTTY := terminalWidth(stderr)
	if format != "terminal" || output != "" || mode != "text" || !interactive(c) || !stderrTTY || os.Getenv("CI") != "" {
		return nil, func() {}
	}
	phases := make(chan application.ScanPhase, 2)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(260 * time.Millisecond)
		defer timer.Stop()
		var phase application.ScanPhase
		visible := false
		write := func() {
			switch phase {
			case application.ScanCollecting:
				_, _ = fmt.Fprintln(stderr, "LASA · Collecting metadata…")
			case application.ScanEvaluating:
				_, _ = fmt.Fprintln(stderr, "LASA · Evaluating rules…")
			}
		}
		for {
			select {
			case <-c.Context().Done():
				return
			case <-stop:
				return
			case <-timer.C:
				visible = true
				write()
			case phase = <-phases:
				if visible {
					write()
				}
			}
		}
	}()
	return func(phase application.ScanPhase) {
			select {
			case phases <- phase:
			default:
			}
		}, func() {
			close(stop)
			<-done
		}
}
