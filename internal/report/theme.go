package report

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

// uiGlyphs holds semantic symbols with clean Unicode and pure-ASCII variants.
// Every symbol has deterministic 1-cell or explicit fixed width (no emoji or Nerd Fonts).
type uiGlyphs struct {
	Observed     string
	Deduced      string
	Conditional  string
	Requires     string
	Unknown      string
	Impact       string
	Pass         string
	Warn         string
	Fail         string
	Bullet       string
	Arrow        string
	DeducedArrow string
	CondArrow    string
	BarFull      string
	BarEmpty     string
	Rule         string
	Dot          string
	TreeMid      string
	TreeEnd      string
	TreePipe     string
}

var unicodeGlyphs = uiGlyphs{
	Observed:     "●",
	Deduced:      "◆",
	Conditional:  "▲",
	Requires:     "◇",
	Unknown:      "○",
	Impact:       "■",
	Pass:         "✓",
	Warn:         "!",
	Fail:         "✗",
	Bullet:       "▸",
	Arrow:        "──▶",
	DeducedArrow: "━━▶",
	CondArrow:    "┄┄▶",
	BarFull:      "█",
	BarEmpty:     "░",
	Rule:         "─",
	Dot:          "·",
	TreeMid:      "├─ ",
	TreeEnd:      "└─ ",
	TreePipe:     "│  ",
}

var asciiGlyphs = uiGlyphs{
	Observed:     "*",
	Deduced:      "+",
	Conditional:  "^",
	Requires:     "?",
	Unknown:      "o",
	Impact:       "!",
	Pass:         "+",
	Warn:         "!",
	Fail:         "x",
	Bullet:       ">",
	Arrow:        "-->",
	DeducedArrow: "==>",
	CondArrow:    "..>",
	BarFull:      "#",
	BarEmpty:     "-",
	Rule:         "-",
	Dot:          "|",
	TreeMid:      "|- ",
	TreeEnd:      "`- ",
	TreePipe:     "|  ",
}

// uiTheme encapsulates the LASA terminal design system for a specific target
// width, color capability, background polarity, and Unicode/ASCII/Plain mode.
type uiTheme struct {
	width      int
	maxWidth   int
	profile    colorprofile.Profile
	dark       bool
	ascii      bool
	plain      bool
	glyphs     uiGlyphs
	panelBdr   lipgloss.Border
	tableBdr   lipgloss.Border
	calloutBdr lipgloss.Border

	// Precomputed semantic colors (nil in monochrome/plain mode).
	brand        color.Color
	brandSub     color.Color
	border       color.Color
	borderStrong color.Color
	text         color.Color
	muted        color.Color
	dim          color.Color
	surface      color.Color
	pillBg       color.Color

	criticalFg color.Color
	criticalBg color.Color
	highFg     color.Color
	highBg     color.Color
	mediumFg   color.Color
	lowFg      color.Color
	infoFg     color.Color

	passFg color.Color
	warnFg color.Color
	failFg color.Color
}

func newTheme(opts TerminalOptions) uiTheme {
	w := opts.Width
	if w <= 0 {
		w = 100
	}
	w = max(20, w)
	// Keep ultra-wide terminals readable without stretching tables to 220 chars of whitespace.
	layoutW := min(160, w)

	profile := colorprofile.Ascii
	if opts.Color && !opts.Plain {
		switch {
		case opts.TrueColor:
			profile = colorprofile.TrueColor
		case opts.ANSI256:
			profile = colorprofile.ANSI256
		default:
			profile = colorprofile.ANSI
		}
	}

	ascii := opts.ASCII || opts.Plain
	glyphs := unicodeGlyphs
	panelBdr := lipgloss.RoundedBorder()
	tableBdr := lipgloss.NormalBorder()
	calloutBdr := lipgloss.ThickBorder()
	if ascii {
		glyphs = asciiGlyphs
		panelBdr = lipgloss.ASCIIBorder()
		tableBdr = lipgloss.ASCIIBorder()
		calloutBdr = lipgloss.Border{Left: "|"}
	}

	t := uiTheme{
		width:      layoutW,
		maxWidth:   w,
		profile:    profile,
		dark:       !opts.LightBackground,
		ascii:      ascii,
		plain:      opts.Plain,
		glyphs:     glyphs,
		panelBdr:   panelBdr,
		tableBdr:   tableBdr,
		calloutBdr: calloutBdr,
	}

	t.brand = t.pick("#38BDF8", "#0369A1", "6", "4")
	t.brandSub = t.pick("#2DD4BF", "#0F766E", "6", "6")
	t.border = t.pick("#475569", "#64748B", "8", "8")
	t.borderStrong = t.pick("#38BDF8", "#0284C7", "6", "4")
	// Leave primary body text on the terminal's native foreground color so body
	// text stays readable in both dark and light terminals even when OSC 11 /
	// COLORFGBG background detection is unavailable.
	t.text = nil
	t.muted = t.pick("#94A3B8", "#334155", "7", "8")
	t.dim = t.pick("#94A3B8", "#475569", "8", "8")
	t.surface = t.pick("#1E293B", "#F1F5F9", "0", "7")
	t.pillBg = t.pick("#1E293B", "#E2E8F0", "0", "7")

	t.criticalFg = t.pick("#FFFFFF", "#FFFFFF", "15", "15")
	t.criticalBg = t.pick("#E11D48", "#BE123C", "1", "1")
	t.highFg = t.pick("#FB923C", "#C2410C", "1", "1")
	t.highBg = t.pick("#7C2D12", "#FFEDD5", "1", "1")
	t.mediumFg = t.pick("#FACC15", "#92400E", "3", "3")
	t.lowFg = t.pick("#38BDF8", "#0369A1", "6", "4")
	t.infoFg = t.pick("#94A3B8", "#334155", "7", "8")

	t.passFg = t.pick("#34D399", "#047857", "2", "2")
	t.warnFg = t.pick("#FBBF24", "#B45309", "3", "3")
	t.failFg = t.pick("#F87171", "#B91C1C", "1", "1")
	return t
}

func (t uiTheme) pick(darkHex, lightHex, darkANSI, lightANSI string) color.Color {
	if t.profile == colorprofile.Ascii {
		return nil
	}
	if t.profile == colorprofile.ANSI {
		if t.dark {
			return t.profile.Convert(lipgloss.Color(darkANSI))
		}
		return t.profile.Convert(lipgloss.Color(lightANSI))
	}
	hex := darkHex
	if !t.dark {
		hex = lightHex
	}
	return t.profile.Convert(lipgloss.Color(hex))
}

func (t uiTheme) hasColor() bool {
	return t.profile != colorprofile.Ascii
}

func (t uiTheme) styled(fg color.Color, bold bool, text string) string {
	if !t.hasColor() {
		return text
	}
	s := lipgloss.NewStyle()
	if fg != nil {
		s = s.Foreground(fg)
	}
	if bold {
		s = s.Bold(true)
	}
	return s.Render(text)
}

func (t uiTheme) severityColor(sev string) color.Color {
	switch strings.ToLower(sev) {
	case "critical":
		return t.criticalBg
	case "high":
		return t.highFg
	case "medium":
		return t.mediumFg
	case "low":
		return t.lowFg
	default:
		return t.infoFg
	}
}

// severityBadge renders a concise, consistent severity tag whose visible text
// is identical in color and monochrome modes so color never alters layout.
func (t uiTheme) severityBadge(sev string, compact bool) string {
	// Severity is report data: a loaded report can put anything in it.
	s := strings.ToLower(Safe(sev))
	label := strings.ToUpper(s)
	if compact {
		switch s {
		case "critical":
			label = "CRIT"
		case "high":
			label = "HIGH"
		case "medium":
			label = "MED "
		case "low":
			label = "LOW "
		case "informational":
			label = "INFO"
		}
	} else if s == "informational" {
		label = "INFO"
	}
	if !t.hasColor() {
		return label
	}
	switch s {
	case "critical":
		return lipgloss.NewStyle().Bold(true).Foreground(t.criticalFg).Background(t.criticalBg).Render(label)
	case "high":
		return lipgloss.NewStyle().Bold(true).Foreground(t.highFg).Render(label)
	case "medium":
		return lipgloss.NewStyle().Bold(true).Foreground(t.mediumFg).Render(label)
	case "low":
		return lipgloss.NewStyle().Bold(true).Foreground(t.lowFg).Render(label)
	default:
		return lipgloss.NewStyle().Foreground(t.infoFg).Render(label)
	}
}

// statusBadge renders operational status pills such as COMPLETE, PARTIAL, PASS, FAIL, WARN.
// Visible text is identical across color and monochrome modes.
func (t uiTheme) statusBadge(status string) string {
	up := strings.ToUpper(strings.TrimSpace(Safe(status)))
	var fg color.Color
	var prefix string
	switch up {
	case "COMPLETE", "PASS", "OK", "VALID", "RESOLVED", "UP TO DATE":
		fg = t.passFg
		prefix = t.glyphs.Pass + " "
	case "PARTIAL", "WARN", "WARNING", "CHANGED", "HELD", "UNAVAILABLE", "UNKNOWN", "UPDATE AVAILABLE", "LOCKED":
		fg = t.warnFg
		prefix = t.glyphs.Warn + " "
	case "FAIL", "FAILED", "ERROR", "NEW", "CRITICAL":
		fg = t.failFg
		prefix = t.glyphs.Fail + " "
	default:
		if strings.ToLower(up) == "high" || strings.ToLower(up) == "medium" || strings.ToLower(up) == "low" || strings.ToLower(up) == "informational" || strings.ToLower(up) == "info" {
			return t.severityBadge(up, false)
		}
		fg = t.brand
	}
	text := prefix + up
	if !t.hasColor() {
		return text
	}
	return lipgloss.NewStyle().Bold(true).Foreground(fg).Render(text)
}

func (t uiTheme) ruleLine(width int) string {
	if width <= 0 {
		return ""
	}
	line := strings.Repeat(t.glyphs.Rule, width)
	return t.styled(t.border, false, line)
}

func (t uiTheme) sectionHeader(title, rightNote string) string {
	safeTitle := strings.ToUpper(Safe(title))
	safeNote := Safe(rightNote)
	if t.plain {
		if safeNote != "" {
			combined := safeTitle + " (" + safeNote + ")"
			if lipgloss.Width(combined) <= t.width {
				return combined
			}
			return strings.Join(wrapLines(combined, t.width), "\n")
		}
		return strings.Join(wrapLines(safeTitle, t.width), "\n")
	}
	left := t.styled(t.brand, true, safeTitle)
	lw := lipgloss.Width(left)
	if safeNote != "" {
		noteStyled := t.styled(t.muted, false, safeNote)
		rw := lipgloss.Width(noteStyled)
		gap := t.width - lw - rw - 2
		if gap >= 3 {
			return left + " " + t.ruleLine(gap) + " " + noteStyled
		}
		if lw+rw+3 <= t.width {
			return left + " " + t.styled(t.dim, false, t.glyphs.Dot) + " " + noteStyled
		}
		return strings.Join(wrapLines(safeTitle, t.width), "\n") + "\n" + t.styled(t.muted, false, strings.Join(wrapLines(safeNote, t.width), "\n"))
	}
	gap := t.width - lw - 1
	if gap >= 3 {
		return left + " " + t.ruleLine(gap)
	}
	return t.styled(t.brand, true, strings.Join(wrapLines(safeTitle, t.width), "\n"))
}
