package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

var (
	unicodeSpinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	asciiSpinner   = []string{"|", "/", "-", "\\"}
)

type collectorStatus struct {
	name   string
	status application.ScanEventStatus
	detail string
	gaps   int
}

// scanProgress preserves the phase-callback signature for tests while delegating
// to the richer live event progress renderer. Its only callers are in
// terminal_linux_test.go, which Go's implicit _linux_test.go suffix excludes
// from any non-Linux build -- so a staticcheck run on windows-latest/
// macos-latest sees this as unused even though it is genuinely exercised on
// Linux. Not dead code; a cross-platform static-analysis visibility artifact.
//
//lint:ignore U1000 only called from the Linux-only terminal_linux_test.go -- see comment above
func scanProgress(c *cobra.Command, format, output string) (func(application.ScanPhase), func()) {
	onEvent, stop := scanEventProgress(c, format, output)
	if onEvent == nil {
		return nil, stop
	}
	return func(phase application.ScanPhase) {
		switch phase {
		case application.ScanCollecting:
			onEvent(application.ScanEvent{Phase: phase, Name: "collect", Status: application.EventStarted})
		case application.ScanEvaluating:
			onEvent(application.ScanEvent{Phase: phase, Name: "evaluate", Status: application.EventStarted})
		}
	}, stop
}

// scanEventProgress displays real collector and evaluation lifecycle updates on
// stderr for interactive terminal scans. It never invents percentages or ETAs,
// never writes to stdout, and always restores terminal state on exit or Ctrl+C.
func scanEventProgress(c *cobra.Command, format, output string) (func(application.ScanEvent), func()) {
	mode, _ := c.Flags().GetString("diagnostics-format")
	stderr := c.ErrOrStderr()
	width, stderrTTY := terminalWidth(stderr)
	if format != "terminal" || output != "" || mode != "text" || !interactive(c) || !stderrTTY || os.Getenv("CI") != "" {
		return nil, func() {}
	}

	opts := terminalOptions(c)
	frames := unicodeSpinner
	if opts.ASCII {
		frames = asciiSpinner
	}

	events := make(chan application.ScanEvent, 32)
	stop, done := make(chan struct{}), make(chan struct{})
	startedAt := time.Now()

	go func() {
		defer close(done)
		delay := time.NewTimer(260 * time.Millisecond)
		defer delay.Stop()
		var ticker *time.Ticker
		var tickC <-chan time.Time

		visible := false
		drawnLines := 0
		frameIdx := 0
		var phase application.ScanPhase
		order := []string{}
		items := map[string]*collectorStatus{}

		clearBlock := func() {
			if drawnLines == 0 {
				return
			}
			// Move cursor up to first line of block and clear to end of screen.
			_, _ = fmt.Fprintf(stderr, "\r\x1b[%dA\x1b[J", drawnLines)
			drawnLines = 0
		}

		render := func() {
			if !visible {
				return
			}
			clearBlock()
			spinner := frames[frameIdx%len(frames)]
			frameIdx++
			elapsed := time.Since(startedAt).Round(100 * time.Millisecond)

			headline := "Collecting metadata"
			if phase == application.ScanEvaluating {
				headline = "Evaluating rules"
			}
			completedCollectors := 0
			totalCollectors := 0
			for _, name := range order {
				if name == "collect" || name == "correlate" || name == "evaluate" {
					continue
				}
				totalCollectors++
				st := items[name].status
				if st == application.EventCompleted || st == application.EventPartial || st == application.EventFailed {
					completedCollectors++
				}
			}

			var lines []string
			stepCount := ""
			if totalCollectors > 0 {
				stepCount = fmt.Sprintf(" (%d/%d collectors)", completedCollectors, totalCollectors)
			}
			lines = append(lines, fmt.Sprintf("%s LASA · %s%s · %s", spinner, headline, stepCount, elapsed))
			for _, name := range order {
				if name == "collect" {
					continue
				}
				st := items[name]
				mark := spinner
				if st.status == application.EventCompleted {
					mark = "✓"
					if opts.ASCII {
						mark = "+"
					}
				} else if st.status == application.EventPartial {
					mark = "!"
				} else if st.status == application.EventFailed {
					mark = "✗"
					if opts.ASCII {
						mark = "x"
					}
				}
				label := progressLabel(name)
				line := fmt.Sprintf("  %s %-18s", mark, label)
				if st.detail != "" {
					line += " " + report.Safe(st.detail)
				} else if st.status == application.EventStarted {
					line += " running…"
				}
				if st.gaps > 0 {
					line += fmt.Sprintf(" (%d gaps)", st.gaps)
				}
				if width > 12 && len(line) > width-1 {
					line = line[:width-1]
				}
				lines = append(lines, line)
			}
			out := strings.Join(lines, "\n") + "\n"
			_, _ = fmt.Fprint(stderr, out)
			drawnLines = len(lines)
		}

		defer func() {
			if ticker != nil {
				ticker.Stop()
			}
			if visible {
				clearBlock()
				_, _ = fmt.Fprint(stderr, "\x1b[?25h") // restore cursor
			}
		}()

		applyEvent := func(ev application.ScanEvent) {
			if ev.Phase != 0 {
				phase = ev.Phase
			}
			if ev.Name != "" {
				st, exists := items[ev.Name]
				if !exists {
					st = &collectorStatus{name: ev.Name}
					items[ev.Name] = st
					order = append(order, ev.Name)
				}
				st.status = ev.Status
				if ev.Detail != "" {
					st.detail = ev.Detail
				}
				st.gaps = ev.Gaps
			}
		}

		for {
			select {
			case <-c.Context().Done():
				return
			case <-stop:
				return
			case <-delay.C:
				visible = true
				_, _ = fmt.Fprint(stderr, "\x1b[?25l") // hide cursor while animating
				ticker = time.NewTicker(120 * time.Millisecond)
				tickC = ticker.C
				render()
			case <-tickC:
				render()
			case ev := <-events:
				applyEvent(ev)
				if visible {
					render()
				}
			}
		}
	}()

	return func(ev application.ScanEvent) {
			select {
			case events <- ev:
			default:
			}
		}, func() {
			close(stop)
			<-done
		}
}

func progressLabel(name string) string {
	switch name {
	case "process":
		return "Process inspection"
	case "network":
		return "Network sockets"
	case "kernel":
		return "Kernel controls"
	case "identity":
		return "Identity & isolation"
	case "filesystem":
		return "Filesystem metadata"
	case "sensor":
		return "Runtime sensor"
	case "correlate":
		return "Evidence correlation"
	case "evaluate":
		return "Rule evaluation"
	default:
		return name
	}
}
