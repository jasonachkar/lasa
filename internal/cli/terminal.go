package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/tui"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func renderReport(c *cobra.Command, snapshot domain.Snapshot, format, output string) ([]byte, error) {
	if format == "terminal" {
		options := report.TerminalOptions{Plain: true}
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
// a terminal and honors NO_COLOR and TERM=dumb; --plain disables borders and
// colors explicitly.
func terminalOptions(c *cobra.Command) report.TerminalOptions {
	mode, _ := c.Flags().GetString("color")
	plain, _ := c.Flags().GetBool("plain")
	opts := terminalAppearance(c.OutOrStdout(), mode)
	if plain {
		opts.Plain = true
		opts.Color = false
		opts.ASCII = true
	}
	return opts
}

func tuiOptions(c *cobra.Command) tui.Options {
	opts := terminalOptions(c)
	return tui.Options{
		Color:           opts.Color,
		TrueColor:       opts.TrueColor,
		ANSI256:         opts.ANSI256,
		LightBackground: opts.LightBackground,
		ASCII:           opts.ASCII,
	}
}

func terminalAppearance(w io.Writer, mode string) report.TerminalOptions {
	options := report.TerminalOptions{}
	width, tty := terminalWidth(w)
	if tty {
		options.Width = width
	} else if cols, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && cols >= 20 {
		options.Width = cols
	}
	term := strings.ToLower(os.Getenv("TERM"))
	dumb := term == "dumb"
	switch mode {
	case "always":
		options.Color = true
	case "never":
	default:
		options.Color = tty && os.Getenv("NO_COLOR") == "" && !dumb
	}

	// Non-TTY destinations default to clean plain text unless --color=always was
	// explicitly requested (for example piping into `less -R`).
	if !tty && mode != "always" {
		options.Plain = true
	}

	colorTerm := strings.ToLower(os.Getenv("COLORTERM"))
	options.TrueColor = colorTerm == "truecolor" || colorTerm == "24bit" || strings.HasSuffix(term, "-direct")
	options.ANSI256 = options.TrueColor || strings.Contains(term, "256color")

	switch strings.ToLower(strings.TrimSpace(os.Getenv("LASA_THEME"))) {
	case "light":
		options.LightBackground = true
	case "dark":
		options.LightBackground = false
	default:
		if fgbg := os.Getenv("COLORFGBG"); fgbg != "" {
			palette := strings.Split(fgbg, ";")
			if background, err := strconv.Atoi(palette[len(palette)-1]); err == nil {
				options.LightBackground = background == 7 || background >= 9 && background <= 15 || background >= 244
			}
		} else if options.Color && tty {
			if outFile, ok := w.(*os.File); ok && outFile == os.Stdout {
				if _, inTTY := terminalWidth(os.Stdin); inTTY {
					options.LightBackground = !lipgloss.HasDarkBackground(os.Stdin, outFile)
				}
			}
		}
	}

	options.ASCII = dumb || isASCIILocale()
	return options
}

func isASCIILocale() bool {
	for _, key := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		val := strings.TrimSpace(os.Getenv(key))
		if val == "" {
			continue
		}
		upper := strings.ToUpper(val)
		if strings.Contains(upper, "UTF-8") || strings.Contains(upper, "UTF8") {
			return false
		}
		if upper == "C" || upper == "POSIX" {
			return true
		}
		return false
	}
	return false
}

func interactive(c *cobra.Command) bool {
	plain, _ := c.Flags().GetBool("plain")
	if plain {
		return false
	}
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
	usage := report.TerminalSection{
		Title: "Usage",
		Items: []report.TerminalItem{{Title: c.UseLine(), Copyable: true}},
	}
	var cmdRows [][]string
	for _, command := range c.Commands() {
		if command.IsAvailableCommand() {
			cmdRows = append(cmdRows, []string{command.Name(), command.Short})
		}
	}
	var sections []report.TerminalSection
	sections = append(sections, usage)
	if len(cmdRows) > 0 {
		sections = append(sections, report.TerminalSection{
			Title: "Commands",
			Table: &report.TerminalTable{Headers: []string{"Command", "Description"}, Rows: cmdRows, StatusCol: -1},
		})
	}
	flagsSection := func(title string, set *pflag.FlagSet) *report.TerminalSection {
		var rows [][]string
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
			rows = append(rows, []string{name, detail})
		})
		if len(rows) == 0 {
			return nil
		}
		return &report.TerminalSection{
			Title: title,
			Table: &report.TerminalTable{Headers: []string{"Flag", "Description"}, Rows: rows, StatusCol: -1},
		}
	}
	if local := flagsSection("Options", c.LocalFlags()); local != nil {
		sections = append(sections, *local)
	}
	if global := flagsSection("Global options", c.InheritedFlags()); global != nil {
		sections = append(sections, *global)
	}
	if c.Example != "" {
		examples := report.TerminalSection{Title: "Examples"}
		for _, line := range strings.Split(c.Example, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				examples.Items = append(examples.Items, report.TerminalItem{Title: trimmed, Copyable: true})
			}
		}
		if len(examples.Items) > 0 {
			sections = append(sections, examples)
		}
	}
	_ = show(c, c.CommandPath(), c.Short, sections...)
}
