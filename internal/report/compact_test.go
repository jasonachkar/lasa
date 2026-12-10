package report

import (
	"regexp"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestCompactTerminal(t *testing.T) {
	s := terminalFixture()
	for _, width := range []int{32, 44, 60, 80, 100, 110, 140, 180, 220} {
		plain := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true}))
		colored := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true, Color: true}))
		if regexp.MustCompile("\x1b\\[[0-9;]+m").ReplaceAllString(colored, "") != plain {
			t.Fatal("color changes compact content")
		}
		for _, line := range strings.Split(plain, "\n") {
			if visible(line) > width {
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
	for _, want := range []string{"Coverage    Partial", "No findings", "Collection incomplete. Some findings may be missing."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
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
