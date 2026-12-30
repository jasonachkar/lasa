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
		{"CRITICAL", "high", true},
		{"High", "HIGH", true},
		{" critical ", " high ", true},
		{"medium", "HIGH", false},
	} {
		if got := meetsMinimum(tc.severity, tc.minimum); got != tc.want {
			t.Errorf("%s >= %s: got %t", tc.severity, tc.minimum, got)
		}
	}
}

func TestCompactSeverityNormalizationInSummaryAndTable(t *testing.T) {
	s := terminalFixture()
	s.Findings[0].Severity = "CRITICAL"
	s.Findings[1].Severity = " Medium "

	totals := summarizeFindings(s.Findings)
	if totals.bySeverity["critical"] != 1 || totals.bySeverity["medium"] != 1 {
		t.Fatalf("expected normalized severity counts, got %+v", totals.bySeverity)
	}

	out := string(RenderTerminal(s, TerminalOptions{Width: 140, Compact: true, MinimumSeverity: "HIGH"}))
	if !strings.Contains(out, "1 of 2 findings match") {
		t.Fatalf("expected case-insensitive --min-severity match:\n%s", out)
	}
	if !strings.Contains(out, "│ CRIT") {
		t.Fatalf("expected compact CRIT label for uppercase severity:\n%s", out)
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

func TestLongCrossPlatformCollectorTableAllWidthsAndLightTheme(t *testing.T) {
	s := terminalFixture()
	s.Host.OS = "darwin"
	s.Coverage = []domain.Coverage{
		{Collector: "darwin-accounts-storage-privacy", Complete: false, Attempted: 43, Successful: 4, Inconclusive: 39, Scope: "macOS local accounts, sudo policy, FileVault/APFS storage, Time Machine, and MDM privacy preferences"},
		{Collector: "darwin-certs-logs-mdm-software", Complete: false, Attempted: 86, Successful: 29, Inconclusive: 45, Unsupported: 12, Scope: "macOS certificates, audit/logging, MDM profiles, package inventory, browser policies, dev workloads, processes, and integrity"},
		{Collector: "win-workstation-policy-storage", Complete: true, Attempted: 36, Successful: 36, Scope: "Windows desktop/browser/Office policies, filesystem hardening, storage, TLS, GPO/MDM, and runtimes"},
		{Collector: "darwin-vulnerability", Complete: true, Attempted: 0, Successful: 0, Scope: "macOS product/build version correlation against an offline Apple security-release advisory database"},
	}

	for _, width := range []int{32, 44, 60, 72, 80, 90, 100, 110, 120, 140, 160, 180, 220} {
		plain := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true}))
		dark := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true, Color: true, TrueColor: true}))
		light := string(RenderTerminal(s, TerminalOptions{Width: width, Compact: true, Color: true, TrueColor: true, LightBackground: true}))

		if stripSGR(dark) != plain {
			t.Fatalf("width %d: dark color altered visible layout", width)
		}
		if stripSGR(light) != plain {
			t.Fatalf("width %d: light color altered visible layout", width)
		}
		if strings.Contains(light, "38;2;241;245;249") || strings.Contains(dark, "38;2;241;245;249") {
			t.Fatalf("width %d: output must not force near-white #F1F5F9 body text", width)
		}
		if !strings.Contains(light, "38;2;3;105;161") {
			t.Fatalf("width %d: expected high-contrast light-mode brand ink (#0369A1)", width)
		}

		inCovTable := false
		covTableWidth := -1
		for _, line := range strings.Split(plain, "\n") {
			w := visible(line)
			if w > width {
				t.Errorf("width %d: line exceeds terminal width (%d > %d): %q", width, w, width, line)
			}
			if strings.Contains(line, "COLLECTOR COVERAGE") {
				inCovTable = true
				covTableWidth = -1
				continue
			}
			if inCovTable {
				if strings.HasPrefix(line, "┌") || strings.HasPrefix(line, "│") || strings.HasPrefix(line, "├") || strings.HasPrefix(line, "└") {
					if covTableWidth < 0 {
						covTableWidth = w
					} else if w != covTableWidth {
						t.Errorf("width %d: misaligned collector coverage border (%d != %d): %q", width, w, covTableWidth, line)
					}
					if strings.HasPrefix(line, "└") {
						inCovTable = false
					}
				}
			}
		}
		if covTableWidth <= 0 {
			t.Errorf("width %d: collector coverage table was not rendered", width)
		}
	}
}
