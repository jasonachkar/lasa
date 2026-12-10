package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"
)

func renderReport(c *cobra.Command, snapshot domain.Snapshot, format, output string) ([]byte, error) {
	if format == "terminal" {
		options := report.TerminalOptions{}
		if output == "" {
			options = terminalOptions(c)
		}
		verbose, _ := c.Flags().GetBool("verbose")
		options.Compact = !verbose
		options.MinimumSeverity, _ = c.Flags().GetString("min-severity")
		options.Limit, _ = c.Flags().GetInt("limit")
		if verbose && !c.Flags().Changed("limit") {
			options.Limit = 0
		}
		return report.RenderTerminal(snapshot, options), nil
	}
	return report.Render(snapshot, format)
}

// terminalOptions adapts layout to the destination. --color=auto colors only
// a terminal and honors NO_COLOR and TERM=dumb; always and never override.
func terminalOptions(c *cobra.Command) report.TerminalOptions {
	mode, _ := c.Flags().GetString("color")
	return terminalAppearance(c.OutOrStdout(), mode)
}

func terminalAppearance(w io.Writer, mode string) report.TerminalOptions {
	options := report.TerminalOptions{}
	width, tty := terminalWidth(w)
	if tty {
		options.Width = width
	}
	switch mode {
	case "always":
		options.Color = true
	case "never":
	default:
		options.Color = tty && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	palette := strings.Split(os.Getenv("COLORFGBG"), ";")
	background, err := strconv.Atoi(palette[len(palette)-1])
	colorTerm := strings.ToLower(os.Getenv("COLORTERM"))
	options.TrueColor = err == nil && (colorTerm == "truecolor" || colorTerm == "24bit")
	options.LightBackground = background == 7 || background >= 9 && background <= 15 || background >= 244
	return options
}

func interactive(c *cobra.Command) bool {
	_, tty := terminalWidth(c.OutOrStdout())
	return tty && os.Getenv("TERM") != "dumb"
}

func show(c *cobra.Command, title, description string, sections ...report.TerminalSection) error {
	_, err := c.OutOrStdout().Write(report.RenderText(title, description, sections, terminalOptions(c)))
	return err
}

func terminalHelp(c *cobra.Command, fallback func(*cobra.Command, []string), args []string) {
	if !interactive(c) {
		fallback(c, args)
		return
	}
	usage := report.TerminalSection{Title: "Usage", Items: []report.TerminalItem{{Title: c.UseLine()}}}
	subcommands := report.TerminalSection{Title: "Commands"}
	for _, command := range c.Commands() {
		if command.IsAvailableCommand() {
			subcommands.Items = append(subcommands.Items, report.TerminalItem{Title: command.Name(), Detail: command.Short})
		}
	}
	flags := func(title string, set *pflag.FlagSet) report.TerminalSection {
		section := report.TerminalSection{Title: title}
		set.VisitAll(func(flag *pflag.Flag) {
			if flag.Hidden || flag.Deprecated != "" {
				return
			}
			name := "--" + flag.Name
			if flag.Shorthand != "" {
				name = "-" + flag.Shorthand + ", " + name
			}
			if flag.Value.Type() != "bool" {
				name += " <" + flag.Value.Type() + ">"
			}
			detail := flag.Usage
			if flag.DefValue != "" && flag.DefValue != "false" && flag.DefValue != "[]" {
				detail += fmt.Sprintf(" (default %s)", flag.DefValue)
			}
			section.Items = append(section.Items, report.TerminalItem{Title: name, Detail: detail})
		})
		return section
	}
	examples := report.TerminalSection{Title: "Examples"}
	if c.Example != "" {
		for _, line := range strings.Split(c.Example, "\n") {
			examples.Items = append(examples.Items, report.TerminalItem{Title: strings.TrimSpace(line), Copyable: true})
		}
	}
	_ = show(c, c.CommandPath(), c.Short, usage, subcommands,
		flags("Options", c.LocalFlags()), flags("Global options", c.InheritedFlags()), examples)
}

func terminalWidth(stdout io.Writer) (int, bool) {
	file, ok := stdout.(*os.File)
	if !ok {
		return 0, false
	}
	size, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, false
	}
	return int(size.Col), true
}
