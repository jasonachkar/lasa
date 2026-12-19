//go:build linux

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jasonachkar/lasa/internal/application"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

func TestDeepProfileFlagPrecedence(t *testing.T) {
	// Default deep profile gets expanded budgets and roots.
	cfg := config.Default()
	cmd := &cobra.Command{Use: "test"}
	configFlags(cmd, &cfg)
	if err := cmd.ParseFlags([]string{"--profile", "deep"}); err != nil {
		t.Fatal(err)
	}
	resolveProfileConfig(cmd, &cfg)
	if cfg.Timeout != 2*time.Minute || cfg.MaxProcesses != 16384 || cfg.MaxFDs != 2048 || cfg.MaxFiles != 16384 || cfg.Workers != 8 {
		t.Fatalf("deep profile did not apply expected defaults: %+v", cfg)
	}
	if len(cfg.Roots) != len(config.StandardRoots)+len(config.DeepAdditionalRoots) {
		t.Fatalf("expected %d deep roots, got %d", len(config.StandardRoots)+len(config.DeepAdditionalRoots), len(cfg.Roots))
	}

	// Explicit user flags must override profile defaults.
	cfg2 := config.Default()
	cmd2 := &cobra.Command{Use: "test"}
	configFlags(cmd2, &cfg2)
	if err := cmd2.ParseFlags([]string{"--profile", "deep", "--timeout", "45s", "--max-files", "250", "--roots", "/etc/ssh"}); err != nil {
		t.Fatal(err)
	}
	resolveProfileConfig(cmd2, &cfg2)
	if cfg2.Timeout != 45*time.Second || cfg2.MaxFiles != 250 || len(cfg2.Roots) != 1 || cfg2.Roots[0] != "/etc/ssh" {
		t.Fatalf("explicit flags did not override deep defaults: %+v", cfg2)
	}
	// Non-overridden flags still inherit deep defaults.
	if cfg2.MaxProcesses != 16384 || cfg2.MaxFDs != 2048 {
		t.Fatalf("non-overridden flags lost deep defaults: %+v", cfg2)
	}
}

func TestStandardVsDeepActualCollection(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("requires Linux euid 0 to compare standard and deep profiles")
	}
	var stdBuf, deepBuf, errBuf bytes.Buffer
	stdStart := time.Now()
	stdCmd := New(&stdBuf, &errBuf)
	stdCmd.SetArgs([]string{"scan", "--profile", "standard", "--format", "json"})
	if err := stdCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("standard scan failed: %v (stderr=%s)", err, errBuf.String())
	}
	stdDur := time.Since(stdStart)

	errBuf.Reset()
	deepStart := time.Now()
	deepCmd := New(&deepBuf, &errBuf)
	deepCmd.SetArgs([]string{"scan", "--profile", "deep", "--format", "json"})
	if err := deepCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("deep scan failed: %v (stderr=%s)", err, errBuf.String())
	}
	deepDur := time.Since(deepStart)

	stdSnap, err := report.Decode(stdBuf.Bytes())
	if err != nil {
		t.Fatalf("decode standard snapshot: %v", err)
	}
	deepSnap, err := report.Decode(deepBuf.Bytes())
	if err != nil {
		t.Fatalf("decode deep snapshot: %v", err)
	}

	if !strings.Contains(deepSnap.Host.Scope, "deep-profile") {
		t.Fatalf("deep scope not recorded: %q", deepSnap.Host.Scope)
	}
	// Deep must NOT silently enable the eBPF runtime sensor.
	for _, c := range deepSnap.Coverage {
		if c.Collector == "sensor" {
			t.Fatal("deep profile must not silently enable eBPF sensor")
		}
	}
	// Deep inspects additional privileged roots (/etc/pam.d, /etc/ld.so.conf.d, /etc/cron.d, etc.)
	// so filesystem attempted count on a real Linux rootfs should exceed standard.
	var stdFS, deepFS int
	for _, c := range stdSnap.Coverage {
		if c.Collector == "filesystem" {
			stdFS = c.Attempted
		}
	}
	for _, c := range deepSnap.Coverage {
		if c.Collector == "filesystem" {
			deepFS = c.Attempted
		}
	}
	if deepFS <= stdFS {
		t.Fatalf("expected deep filesystem attempted (%d) > standard (%d)", deepFS, stdFS)
	}
	t.Logf("standard: dur=%s bytes=%d files_attempted=%d | deep: dur=%s bytes=%d files_attempted=%d",
		stdDur.Round(time.Millisecond), stdBuf.Len(), stdFS,
		deepDur.Round(time.Millisecond), deepBuf.Len(), deepFS)
}

func TestInteractiveFlagValidationAndPlainMode(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := New(&out, &errOut)
	cmd.SetArgs([]string{"scan", "--interactive"})
	err := cmd.ExecuteContext(t.Context())
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("expected interactive TTY error on non-TTY streams, got: %v", err)
	}

	// --plain disables ANSI escapes and borders even on a real PTY.
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "truecolor")
	text := captureTerminal(t, func(c *cobra.Command) {
		c.SetArgs([]string{"doctor", "--plain"})
		_ = c.ExecuteContext(c.Context())
	})
	if strings.Contains(text, "\x1b") || strings.Contains(text, "╭") || strings.Contains(text, "┌") {
		t.Fatalf("--plain must produce no ANSI escapes or box borders:\n%s", text)
	}
}

func TestInteractiveExplorerOnRealPTY(t *testing.T) {
	temp := t.TempDir()
	root := filepath.Join(temp, "etc", "sudoers.d")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(root, "open")
	if err := os.WriteFile(f, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0666); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(temp, "scan.json")
	var out, errOut bytes.Buffer
	scan := New(&out, &errOut)
	scan.SetArgs([]string{"scan", "--profile", "container", "--roots", root, "--format", "json", "--output", snapPath})
	if err := scan.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("fixture scan failed: %v", err)
	}

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	num, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(filepath.Join("/dev/pts", strconv.Itoa(num)), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 32, Col: 120}); err != nil {
		t.Fatal(err)
	}

	readDone := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(master)
		readDone <- string(raw)
	}()

	// Drive real keyboard navigation: help (?), close help (Esc), Tab to Attack Path, quit (q).
	go func() {
		time.Sleep(150 * time.Millisecond)
		_, _ = master.Write([]byte("?"))
		time.Sleep(80 * time.Millisecond)
		_, _ = master.Write([]byte("\x1b"))
		time.Sleep(80 * time.Millisecond)
		_, _ = master.Write([]byte("\t"))
		time.Sleep(80 * time.Millisecond)
		_, _ = master.Write([]byte("q"))
	}()

	cmd := New(slave, slave)
	cmd.SetIn(slave)
	cmd.SetArgs([]string{"report", "--input", snapPath, "--interactive"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("interactive explorer exited with error: %v", err)
	}
	_ = slave.Close()
	captured := <-readDone
	if !strings.Contains(captured, "Explorer") {
		t.Fatalf("PTY output missing Explorer UI:\n%q", captured)
	}
}

func TestLiveEventProgressCollectorLifecycle(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("CI", "")
	stdout := captureTerminal(t, func(outer *cobra.Command) {
		stderr := captureTerminal(t, func(cmd *cobra.Command) {
			cmd.SetOut(outer.OutOrStdout())
			if err := cmd.ParseFlags(nil); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				cmd.SetContext(t.Context())
				onEvent, finish := scanEventProgress(cmd, "terminal", "")
				defer finish()
				if onEvent == nil {
					t.Fatal("expected event progress on interactive terminal")
				}
				onEvent(application.ScanEvent{Phase: application.ScanCollecting, Name: "process", Status: application.EventStarted})
				synctest.Wait()
				time.Sleep(300 * time.Millisecond)
				synctest.Wait()
				onEvent(application.ScanEvent{Phase: application.ScanCollecting, Name: "process", Status: application.EventCompleted, Detail: "42 processes"})
				onEvent(application.ScanEvent{Phase: application.ScanEvaluating, Name: "evaluate", Status: application.EventCompleted, Detail: "2 findings from 18 rules"})
				synctest.Wait()
			})
		})
		for _, want := range []string{"Process inspection", "42 processes", "Rule evaluation", "\x1b[?25h"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("live progress stderr missing %q in %q", want, stderr)
			}
		}
	})
	if stdout != "" {
		t.Fatalf("live progress must never write to stdout: %q", stdout)
	}
}
