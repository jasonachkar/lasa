package report

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestCompactTerminal(t *testing.T) {
	s := terminalFixture()
	for _, width := range []int{32, 44, 80, 110, 140} {
		plain := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true}))
		colored := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true, Color: true}))
		if regexp.MustCompile("\x1b\\[[0-9;]+m").ReplaceAllString(colored, "") != plain {
			t.Fatal("color changes compact content")
		}
		for _, line := range strings.Split(plain, "\n") {
			if utf8.RuneCountInString(line) > width {
				t.Errorf("line exceeds %d columns: %q", width, line)
			}
		}
		for _, want := range []string{"aaaaaaaa", "bbbbbbbb", "Priority", "COLLECTION GAPS", "NOT INSPECTED BY DESIGN", "--verbose"} {
			if !strings.Contains(plain, want) {
				t.Errorf("width %d missing %q", width, want)
			}
		}
		if strings.Contains(plain, "Root access.") || strings.Contains(plain, "\x1b") {
			t.Fatal("compact output contains expanded details or unsafe escapes")
		}
	}
	wide := string(RenderTerminal(s, TerminalOptions{Width: 140, Compact: true}))
	for _, want := range []string{"Writable sudoers configuration", "Local listener [suppressed]", "/etc/sudoers.d/evil", "2 total · 1 active · 1 suppressed"} {
		if !strings.Contains(wide, want) {
			t.Errorf("wide output missing %q", want)
		}
	}
}

func TestCompactSeverityFilterDoesNotChangeSnapshot(t *testing.T) {
	s := terminalFixture()
	out := string(RenderTerminal(s, TerminalOptions{Width: 140, Compact: true, MinimumSeverity: "high"}))
	if !strings.Contains(out, "Showing 1 of 2") || !strings.Contains(out, "aaaaaaaa") || strings.Contains(out, "bbbbbbbb") || len(s.Findings) != 2 {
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
	for _, want := range []string{"Coverage: partial", "No findings", "Incomplete collection can leave findings undetected."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
