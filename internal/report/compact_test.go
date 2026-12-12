package report

import (
	"regexp"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

var sgrPattern = regexp.MustCompile(`\x1b\[[0-9;:]*m`)

func stripSGR(s string) string {
	return sgrPattern.ReplaceAllString(s, "")
}

func TestCompactTerminal(t *testing.T) {
	s := terminalFixture()
	for _, width := range []int{32, 44, 60, 80, 100, 110, 120, 140, 180, 220} {
		plain := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true}))
		colored := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true, Color: true, TrueColor: true}))
		if stripSGR(colored) != plain {
			t.Fatalf("width %d: color changes compact visible content", width)
		}
		for _, line := range strings.Split(plain, "\n") {
			if visible(line) > width {
				t.Errorf("width %d: line exceeds %d columns (%d): %q", width, width, visible(line), line)
			}
		}
		for _, want := range []string{"aaaaaaaa", "bbbbbbbb", "COLLECTION GAPS", "NOT INSPECTED BY DESIGN", "--verbose", "SEVERITY DISTRIBUTION"} {
			if !strings.Contains(plain, want) {
				t.Errorf("width %d missing %q", width, want)
			}
		}
		if strings.Contains(plain, "Root access.") || strings.Contains(plain, "\x1b") {
			t.Fatalf("width %d: compact output contains expanded details or unsafe escapes", width)
		}
	}
	wide := string(RenderTerminal(s, TerminalOptions{Width: 140, Compact: true}))
	for _, want := range []string{"Writable sudoers configuration", "Local listener [suppressed]", "/etc/sudoers.d/evil", "2 total · 1 active · 1 suppressed", "COLLECTOR COVERAGE", "TOP ACTIONABLE RECOMMENDATIONS"} {
		if !strings.Contains(wide, want) {
			t.Errorf("wide output missing %q", want)
		}
	}
}

func TestCompactSeverityFilterDoesNotChangeSnapshot(t *testing.T) {
	s := terminalFixture()
	out := string(RenderTerminal(s, TerminalOptions{Width: 140, Compact: true, MinimumSeverity: "high"}))
	if !strings.Contains(out, "1 of 2 findings match") || !strings.Contains(out, "aaaaaaaa") || strings.Contains(out, "bbbbbbbb") || len(s.Findings) != 2 {
		t.Fatalf("unexpected filtered output:\n%s", out)
	}
	for _, tc := range []struct {
		severity, minimum string
		want              bool
	}{
		{"critical", "high", true},
		{"high", "high", true},
		{"medium", "high", false},
		{"low", "informational", true},
		{"informational", "low", false},
		{"low", "", true},
	} {
		if got := meetsMinimum(tc.severity, tc.minimum); got != tc.want {
			t.Errorf("%s >= %s: got %t", tc.severity, tc.minimum, got)
		}
	}
}

func TestCompactEmptyPartialScan(t *testing.T) {
	out := string(RenderTerminal(domain.Snapshot{ScanID: "test"}, TerminalOptions{Width: 110, Compact: true}))
	for _, want := range []string{"PARTIAL", "No findings", "Collection incomplete. Some findings may be missing."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestTerminalUnicodeAndLimit(t *testing.T) {
	s := terminalFixture()
	s.Findings[1].Title = strings.Repeat("資産Cafe\u0301 ", 16)
	s.Findings[1].Evidence = []string{"evidence-key"}
	s.Observations = []domain.Observation{{ID: "evidence-key", Key: "permission", Value: "read-only"}}
	plain := string(RenderTerminal(s, TerminalOptions{Width: 32, Compact: true, Limit: 1}))
	for _, line := range strings.Split(plain, "\n") {
		if visible(line) > 32 || strings.HasPrefix(strings.TrimSpace(line), "\u0301") {
			t.Errorf("invalid wrapping: %q", line)
		}
	}
	if strings.Count(plain, "Cafe\u0301") != 16 || !strings.Contains(plain, "1 omitted") {
		t.Fatalf("compact output lost title text or the omitted count:\n%s", plain)
	}
	verbose := string(RenderTerminal(s, TerminalOptions{Width: 100, MinimumSeverity: "high"}))
	if !strings.Contains(verbose, "permission = read-only") || strings.Contains(verbose, "Local listener") {
		t.Fatalf("verbose severity filter lost evidence or included a lower severity:\n%s", verbose)
	}
}

func TestTerminalASCIIAndPlainModes(t *testing.T) {
	s := terminalFixture()
	asciiOut := string(RenderTerminal(s, TerminalOptions{Width: 100, Compact: true, ASCII: true}))
	for _, r := range asciiOut {
		if r > 127 {
			// Skip the intentional non-ASCII middle dot only if any leaked
			if r == '·' {
				continue
			}
			t.Errorf("ASCII mode emitted non-ASCII rune %U in:\n%s", r, asciiOut)
			break
		}
	}
	if strings.Contains(asciiOut, "\x1b") {
		t.Fatal("ASCII monochrome mode emitted ANSI escapes")
	}
	plainOut := string(RenderTerminal(s, TerminalOptions{Width: 100, Compact: true, Plain: true, Color: true}))
	if strings.Contains(plainOut, "\x1b") || strings.Contains(plainOut, "╭") || strings.Contains(plainOut, "┌") {
		t.Fatalf("Plain mode must emit no ANSI escapes or Unicode box borders:\n%s", plainOut)
	}
}
