package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

func TestInteractiveCommands(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	t.Setenv("COLORTERM", "truecolor")
	t.Setenv("COLORFGBG", "0;15")

	temp := t.TempDir()
	root := filepath.Join(temp, "etc", "sudoers.d")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(root, "metadata-fixture")
	if err := os.WriteFile(fixture, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixture, 0666); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(temp, "scan.json")
	captureTerminal(t, func(cmd *cobra.Command) {
		cmd.SetArgs([]string{"scan", "--profile", "container", "--roots", root, "--format", "json", "--output", snapshot})
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
	packPath := filepath.Join(temp, "rules.yaml")
	if err := os.WriteFile(packPath, []byte(terminalRulePack), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"help", []string{"--help"}, []string{"USAGE", "COMMANDS", "EXAMPLES"}},
		{"scan help", []string{"scan", "--help"}, []string{"--min-severity", "--limit", "--interactive", "GLOBAL OPTIONS"}},
		{"version", []string{"version"}, []string{"LASA", domain.Version}},
		{"doctor", []string{"doctor"}, []string{"LASA", "openat2", "environment", "REQUIRED PREREQUISITES"}},
		{"report", []string{"report", "--input", snapshot, "--verbose", "--min-severity", "high"}, []string{"Display filter", "RECORDED EVIDENCE", "LASA-009"}},
		{"explain", []string{"explain", "LASA-009", "--report", snapshot}, []string{"SUPPORTING EVIDENCE", "CONDITIONAL ATTACK PATH", "PRIORITY CALCULATION", "RELEVANT COLLECTOR COVERAGE"}},
		{"diff", []string{"diff", snapshot, snapshot, "--format", "terminal"}, []string{"CONTINUING", "UNKNOWN"}},
		{"list", []string{"rules", "list", "--rules", packPath}, []string{"RULE CATALOG", "LOCAL-001"}},
		{"validate", []string{"rules", "validate", packPath}, []string{"VALID", "LOCAL-001"}},
		{"predicates", []string{"rules", "predicates"}, []string{"PREDICATE CATALOG", "network.potential"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := captureTerminal(t, func(cmd *cobra.Command) {
				cmd.SetArgs(tc.args)
				if err := cmd.ExecuteContext(t.Context()); err != nil && tc.name != "doctor" {
					t.Fatal(err)
				}
			})
			if !strings.Contains(text, "\x1b[1;38;2;3;105;161m") {
				t.Fatalf("missing light-terminal true color in %q", text)
			}
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Errorf("missing %q in %s", want, text)
				}
			}
		})
	}
}

func TestErrorsOnInteractiveTerminal(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, args := range [][]string{
		{"report", "--input", missing, "--color", "never"},
		{"--color=never", "--bogus"},
	} {
		text := captureTerminal(t, func(cmd *cobra.Command) {
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit 2, got %v", err)
			}
			WriteCommandError(cmd, err)
		})
		if !strings.Contains(text, "Command failed") || !strings.Contains(text, "NEXT STEP") || strings.Contains(text, "\x1b") {
			t.Fatalf("unexpected terminal diagnostic: %s", text)
		}
	}
	text := captureTerminal(t, func(cmd *cobra.Command) {
		cmd.SetArgs([]string{"report", "--input", missing, "--diagnostics-format", "json"})
		WriteCommandError(cmd, cmd.ExecuteContext(t.Context()))
	})
	var diagnostic domain.Diagnostic
	if err := json.Unmarshal([]byte(text), &diagnostic); err != nil || diagnostic.Code != "REPORT_READ_FAILED" {
		t.Fatalf("invalid structured diagnostic: %q (%v)", text, err)
	}
}

func TestScanProgressUsesTerminalStderr(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("CI", "")
	stdout := captureTerminal(t, func(outer *cobra.Command) {
		stderr := captureTerminal(t, func(cmd *cobra.Command) {
			cmd.SetOut(outer.OutOrStdout())
			if err := cmd.ParseFlags(nil); err != nil {
				t.Fatal(err)
			}
			for _, format := range []string{"json", "sarif", "html"} {
				progress, finish := scanProgress(cmd, format, "")
				finish()
				if progress != nil {
					t.Fatalf("progress is enabled for %s output", format)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				cmd.SetContext(t.Context())
				progress, finish := scanProgress(cmd, "terminal", "")
				defer finish()
				if progress == nil {
					t.Fatal("progress is disabled for an interactive terminal")
				}
				progress(application.ScanCollecting)
				synctest.Wait()
				time.Sleep(260 * time.Millisecond)
				synctest.Wait()
				progress(application.ScanEvaluating)
				synctest.Wait()
			})
			cmd.SetOut(io.Discard)
			progress, finish := scanProgress(cmd, "terminal", "")
			finish()
			if progress != nil {
				t.Fatal("progress is enabled for redirected stdout")
			}
		})
		if !strings.Contains(stderr, "Collecting metadata") || !strings.Contains(stderr, "Evaluating rules") {
			t.Fatalf("missing phase updates on stderr: %q", stderr)
		}
	})
	if stdout != "" {
		t.Fatalf("progress wrote to stdout: %q", stdout)
	}
}

func captureTerminal(t *testing.T, run func(*cobra.Command)) string {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(filepath.Join("/dev/pts", strconv.Itoa(number)), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100}); err != nil {
		t.Fatal(err)
	}
	type result struct {
		text []byte
		err  error
	}
	output := make(chan result, 1)
	go func() {
		text, err := io.ReadAll(master)
		output <- result{text, err}
	}()
	run(New(slave, slave))
	if err := slave.Close(); err != nil {
		t.Fatal(err)
	}
	got := <-output
	if got.err != nil && !errors.Is(got.err, unix.EIO) {
		t.Fatal(got.err)
	}
	return strings.ReplaceAll(string(got.text), "\r\n", "\n")
}

const terminalRulePack = `schema: lasa.rules/v1
rules:
  - id: LOCAL-001
    version: "1"
    category: exposure
    subject: process
    title: Potentially reachable listener
    description: Fixture rule for CLI tests.
    severity: low
    confidence: medium
    unknown: skip
    required_evidence: [network.potential]
    prerequisites: [Network access.]
    remediation: Review the listener.
    when: {all: [{predicate: network.potential, op: eq, value: true}]}
`
