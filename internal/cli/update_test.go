package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/update"
)

type cliFakeRunner struct {
	paths     map[string]string
	responses map[string]update.CommandResult
}

func (f *cliFakeRunner) LookPath(name string) (string, error) {
	if p, ok := f.paths[name]; ok {
		return p, nil
	}
	return name, nil
}

func (f *cliFakeRunner) Run(_ context.Context, name string, args []string, _ update.RunOptions) (update.CommandResult, error) {
	key := name + " " + strings.Join(args, " ")
	if res, ok := f.responses[key]; ok {
		return res, nil
	}
	return update.CommandResult{ExitCode: 1}, fmt.Errorf("unexpected command: %s", key)
}

func TestUpdateCommandModes(t *testing.T) {
	origFactory := updateServiceFactory
	t.Cleanup(func() { updateServiceFactory = origFactory })

	makeSvc := func(installed, candidate string) *update.Service {
		policyOut := fmt.Sprintf("lasa:\n  Installed: %s\n  Candidate: %s\n  Version table:\n     %s 500\n        500 https://lasa.secureobs.com/apt stable/main amd64 Packages\n", installed, candidate, candidate)
		r := &cliFakeRunner{
			paths: map[string]string{
				"dpkg-query": "/usr/bin/dpkg-query",
				"apt-mark":   "/usr/bin/apt-mark",
				"apt-cache":  "/usr/bin/apt-cache",
				"apt-get":    "/usr/bin/apt-get",
			},
			responses: map[string]update.CommandResult{
				"dpkg-query -S /usr/bin/lasa":                            {Stdout: "lasa: /usr/bin/lasa\n", ExitCode: 0},
				"apt-mark showhold lasa":                                 {Stdout: "", ExitCode: 0},
				"apt-cache policy lasa":                                  {Stdout: policyOut, ExitCode: 0},
				"/usr/bin/apt-get update -o APT::Update::Error-Mode=any": {ExitCode: 0},
				"/usr/bin/apt-get install --only-upgrade -y lasa":        {ExitCode: 0},
				"/usr/bin/lasa version":                                  {Stdout: candidate + "\n", ExitCode: 0},
			},
		}
		return &update.Service{
			Env: update.Env{
				GOOS:         "linux",
				GOARCH:       "amd64",
				EUID:         0,
				Version:      installed,
				Executable:   func() (string, error) { return "/usr/bin/lasa", nil },
				EvalSymlinks: func(p string) (string, error) { return p, nil },
				ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
				Stat:         func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
				Runner:       r,
			},
		}
	}

	t.Run("check_json_output", func(t *testing.T) {
		updateServiceFactory = func(string) *update.Service { return makeSvc("0.2.2", "0.3.0") }
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update", "--check", "--format", "json"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("update --check --format json failed: %v", err)
		}
		var parsed update.CheckResult
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, out.String())
		}
		if !parsed.UpdateAvailable || parsed.AvailableVersion != "0.3.0" || parsed.Installation.Method != update.MethodAPT {
			t.Fatalf("unexpected check JSON: %+v", parsed)
		}
	})

	t.Run("dry_run_is_nondestructive", func(t *testing.T) {
		updateServiceFactory = func(string) *update.Service { return makeSvc("0.2.2", "0.3.0") }
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update", "--dry-run"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("update --dry-run failed: %v", err)
		}
		if !strings.Contains(out.String(), "no changes made") || !strings.Contains(out.String(), "apt-get install --only-upgrade") {
			t.Fatalf("unexpected dry-run output:\n%s", out.String())
		}
	})

	t.Run("noninteractive_without_yes_refuses", func(t *testing.T) {
		updateServiceFactory = func(string) *update.Service { return makeSvc("0.2.2", "0.3.0") }
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "CONFIRMATION_REQUIRED") {
			t.Fatalf("expected CONFIRMATION_REQUIRED error, got: %v", err)
		}
	})

	t.Run("yes_executes_and_verifies", func(t *testing.T) {
		updateServiceFactory = func(string) *update.Service { return makeSvc("0.2.2", "0.3.0") }
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update", "--yes"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("update --yes failed: %v", err)
		}
		if !strings.Contains(out.String(), "LASA updated: 0.2.2 -> 0.3.0") || !strings.Contains(out.String(), "verified: lasa version=0.3.0") {
			t.Fatalf("unexpected update --yes output:\n%s", out.String())
		}
	})

	t.Run("already_up_to_date", func(t *testing.T) {
		updateServiceFactory = func(string) *update.Service { return makeSvc("0.3.0", "0.3.0") }
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("update (up to date) failed: %v", err)
		}
		if !strings.Contains(out.String(), "status=up_to_date") {
			t.Fatalf("unexpected output:\n%s", out.String())
		}
	})

	t.Run("invalid_flag_combination", func(t *testing.T) {
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update", "--check", "--dry-run"})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected --check --dry-run conflict error")
		}
	})

	t.Run("dry_run_and_apply_json", func(t *testing.T) {
		updateServiceFactory = func(string) *update.Service { return makeSvc("0.2.2", "0.3.0") }
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"update", "--dry-run", "--format", "json"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("dry-run json failed: %v", err)
		}
		if !strings.Contains(out.String(), `"dry_run": true`) {
			t.Fatalf("unexpected dry-run json: %s", out.String())
		}

		out.Reset()
		cmd = New(&out, &errOut)
		cmd.SetArgs([]string{"update", "--yes", "--format", "json"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("apply json failed: %v", err)
		}
		if !strings.Contains(out.String(), `"installed_version": "0.3.0"`) {
			t.Fatalf("unexpected apply json: %s", out.String())
		}
	})

	t.Run("update_sections_and_badges", func(t *testing.T) {
		res := update.CheckResult{
			CurrentVersion:   "0.2.2",
			AvailableVersion: "0.3.0",
			UpdateAvailable:  true,
			Status:           update.StatusUpdateAvailable,
			Source:           "APT",
			MetadataCached:   true,
			ReleaseSummary:   "Security update",
			ReleaseNotesURL:  "https://github.com/jasonachkar/lasa/releases/tag/v0.3.0",
			Warnings:         []string{"multiple binaries"},
			PlannedCommands:  []string{"sudo apt-get install --only-upgrade -y lasa"},
			NextStep:         "Run lasa update",
			Installation:     update.Installation{Method: update.MethodAPT, ResolvedPath: "/usr/bin/lasa", OS: "linux", Arch: "amd64"},
		}
		sections := buildUpdateSections(res, true)
		if len(sections) < 4 {
			t.Fatalf("expected >=4 sections, got %d", len(sections))
		}
		for _, st := range []update.Status{update.StatusUpToDate, update.StatusUpdateAvailable, update.StatusHeld, update.StatusError} {
			if updateStatusBadge(st) == "" {
				t.Fatalf("empty badge for %s", st)
			}
		}
	})
}
