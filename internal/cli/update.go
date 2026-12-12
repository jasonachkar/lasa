package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/update"
	"github.com/spf13/cobra"
)

// updateServiceFactory is overridden in tests to inject fake runners/fetchers
// without invoking real package managers or external networks.
var updateServiceFactory = func(version string) *update.Service {
	return update.NewService(version)
}

func updateCommand() *cobra.Command {
	var checkOnly, dryRun, assumeYes, refresh bool
	var format string

	c := &cobra.Command{
		Use:     "update",
		Short:   "Check for and install LASA updates safely",
		Long:    "Check for and install LASA updates using the package manager that owns the running executable, or verified release assets for standalone installations.\n\nOrdinary scans never make network requests. Only `lasa update` queries package repositories or release metadata.",
		Example: "  lasa update\n  lasa update --check\n  lasa update --check --format json\n  lasa update --dry-run\n  lasa update --yes",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use terminal or json", format))
			}
			if checkOnly && dryRun {
				return failure("CONFIG_INVALID", "validate", "--check/--dry-run", fmt.Errorf("use either --check or --dry-run, not both"))
			}

			svc := updateServiceFactory(domain.Version)
			effectiveRefresh := refresh || (!checkOnly && !dryRun)
			res, err := svc.Check(c.Context(), update.CheckOptions{Refresh: effectiveRefresh})
			if err != nil {
				return failure("UPDATE_FAILED", "check", "lasa", err)
			}

			// Record cached availability for opt-in notifications.
			if res.AvailableVersion != "" {
				update.WriteNoticeCache(svc.Env.HomeDir, res.CurrentVersion, res.AvailableVersion, time.Now().UTC())
			}

			if checkOnly {
				if err := renderUpdateCheck(c, res, format); err != nil {
					return err
				}
				return checkExitError(res)
			}

			if dryRun {
				if err := renderUpdateDryRun(c, res, format); err != nil {
					return err
				}
				return checkExitError(res)
			}

			// If not updatable, report clearly and return appropriate exit code.
			if res.Status == update.StatusUpToDate {
				if err := renderUpdateCheck(c, res, format); err != nil {
					return err
				}
				return nil
			}
			if res.Status != update.StatusUpdateAvailable {
				if err := renderUpdateCheck(c, res, format); err != nil {
					return err
				}
				return failure("UPDATE_UNAVAILABLE", "update", string(res.Installation.Method), fmt.Errorf("%s", res.Detail))
			}

			// Confirm before making changes unless --yes was passed.
			if !assumeYes {
				if format == "json" || !isTerminalInput(c) {
					if format == "terminal" {
						_ = renderUpdateCheck(c, res, format)
					}
					return failure("CONFIRMATION_REQUIRED", "update", "lasa", fmt.Errorf("noninteractive terminal requires --yes to authorize updating LASA from %s to %s", res.CurrentVersion, res.AvailableVersion))
				}
				if err := renderUpdateCheck(c, res, "terminal"); err != nil {
					return err
				}
				approved, err := promptConfirm(c, fmt.Sprintf("Update LASA from %s to %s via %s? [y/N]: ", res.CurrentVersion, res.AvailableVersion, res.Installation.Method))
				if err != nil {
					return failure("UPDATE_CANCELLED", "confirm", "lasa", err)
				}
				if !approved {
					if interactive(c) {
						return show(c, "Update cancelled", "Existing installation was not modified.")
					}
					_, err := fmt.Fprintln(c.OutOrStdout(), "Update cancelled. Existing installation was not modified.")
					return err
				}
			}

			if format == "terminal" && interactive(c) {
				_, _ = fmt.Fprintf(c.ErrOrStderr(), "Updating LASA to %s via %s...\n", report.Safe(res.AvailableVersion), report.Safe(string(res.Installation.Method)))
			}

			applied, err := svc.Apply(c.Context(), res)
			if err != nil {
				return failure("UPDATE_FAILED", "apply", string(res.Installation.Method), err)
			}
			return renderUpdateApply(c, res, applied, format)
		},
	}

	c.Flags().BoolVar(&checkOnly, "check", false, "check for updates without installing or modifying LASA")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "show the planned update actions without modifying packages or files")
	c.Flags().BoolVarP(&assumeYes, "yes", "y", false, "authorize the LASA update without an interactive prompt")
	c.Flags().BoolVar(&refresh, "refresh", false, "refresh package-manager metadata during --check (may require root)")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	return c
}

func checkExitError(res update.CheckResult) error {
	switch res.Status {
	case update.StatusUpToDate, update.StatusUpdateAvailable, update.StatusHeld, update.StatusUnavailable:
		return nil
	default:
		return &ExitError{Code: 2, Err: nil}
	}
}

func renderUpdateCheck(c *cobra.Command, res update.CheckResult, format string) error {
	if format == "json" {
		raw, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		return write(c, raw, "")
	}

	if interactive(c) {
		return show(c, "Update", updateSummaryLine(res), buildUpdateSections(res, false)...)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "LASA update: status=%s\n", res.Status)
	fmt.Fprintf(&b, "installed: %s (%s/%s)\n", report.Safe(res.CurrentVersion), report.Safe(res.Installation.OS), report.Safe(res.Installation.Arch))
	fmt.Fprintf(&b, "method: %s (%s)\n", report.Safe(string(res.Installation.Method)), report.Safe(res.Installation.ResolvedPath))
	if res.AvailableVersion != "" {
		fmt.Fprintf(&b, "available: %s\n", report.Safe(res.AvailableVersion))
	}
	if res.Source != "" {
		sourceNote := res.Source
		if res.MetadataCached {
			sourceNote += " (cached)"
		}
		fmt.Fprintf(&b, "source: %s\n", report.Safe(sourceNote))
	}
	if res.ReleaseSummary != "" {
		fmt.Fprintf(&b, "release: %s\n", report.Safe(res.ReleaseSummary))
	}
	if res.ReleaseNotesURL != "" {
		fmt.Fprintf(&b, "notes: %s\n", report.Safe(res.ReleaseNotesURL))
	}
	if res.Detail != "" {
		fmt.Fprintf(&b, "detail: %s\n", report.Safe(res.Detail))
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", report.Safe(w))
	}
	if res.NextStep != "" {
		fmt.Fprintf(&b, "next: %s\n", report.Safe(res.NextStep))
	}
	return write(c, []byte(strings.TrimSuffix(b.String(), "\n")), "")
}

func renderUpdateDryRun(c *cobra.Command, res update.CheckResult, format string) error {
	if format == "json" {
		payload := struct {
			DryRun bool               `json:"dry_run"`
			Check  update.CheckResult `json:"check"`
		}{DryRun: true, Check: res}
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		return write(c, raw, "")
	}

	if interactive(c) {
		return show(c, "Update dry-run", "No packages, repositories, services or files were modified.", buildUpdateSections(res, true)...)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "LASA update dry-run: status=%s (no changes made)\n", res.Status)
	fmt.Fprintf(&b, "installed: %s -> available: %s\n", report.Safe(res.CurrentVersion), report.Safe(nonEmptyStr(res.AvailableVersion, "none")))
	fmt.Fprintf(&b, "method: %s (%s)\n", report.Safe(string(res.Installation.Method)), report.Safe(res.Installation.ResolvedPath))
	for _, cmd := range res.PlannedCommands {
		fmt.Fprintf(&b, "planned: %s\n", report.Safe(cmd))
	}
	if res.Detail != "" {
		fmt.Fprintf(&b, "detail: %s\n", report.Safe(res.Detail))
	}
	if res.NextStep != "" {
		fmt.Fprintf(&b, "next: %s\n", report.Safe(res.NextStep))
	}
	return write(c, []byte(strings.TrimSuffix(b.String(), "\n")), "")
}

func renderUpdateApply(c *cobra.Command, check update.CheckResult, applied update.ApplyResult, format string) error {
	if format == "json" {
		raw, err := json.MarshalIndent(applied, "", "  ")
		if err != nil {
			return err
		}
		return write(c, raw, "")
	}

	if interactive(c) {
		items := []report.TerminalItem{
			{Status: "PASS", Title: fmt.Sprintf("%s -> %s", applied.PreviousVersion, applied.InstalledVersion), Detail: applied.Detail},
			{Title: "Installation method", Detail: fmt.Sprintf("%s (%s)", applied.Method, check.Installation.ResolvedPath)},
		}
		if applied.Verified {
			items = append(items, report.TerminalItem{Status: "PASS", Title: "Post-update verification", Detail: fmt.Sprintf("Executable verified at version %s", applied.InstalledVersion)})
		}
		sections := []report.TerminalSection{{Title: "Result", Items: items}}
		if applied.DaemonNotice != "" {
			sections = append(sections, report.TerminalSection{
				Title: "Daemon",
				Items: []report.TerminalItem{{Status: "CHANGED", Title: "Restart required", Detail: applied.DaemonNotice}},
			})
		}
		return show(c, "Update complete", "Configuration files and saved scan reports were preserved.", sections...)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "LASA updated: %s -> %s (%s)\n", report.Safe(applied.PreviousVersion), report.Safe(applied.InstalledVersion), report.Safe(string(applied.Method)))
	if applied.Verified {
		fmt.Fprintf(&b, "verified: lasa version=%s\n", report.Safe(applied.InstalledVersion))
	}
	if applied.DaemonNotice != "" {
		fmt.Fprintf(&b, "notice: %s\n", report.Safe(applied.DaemonNotice))
	}
	return write(c, []byte(strings.TrimSuffix(b.String(), "\n")), "")
}

func buildUpdateSections(res update.CheckResult, dryRun bool) []report.TerminalSection {
	rows := [][]string{
		{"Status", updateStatusBadge(res.Status), string(res.Status)},
		{"Installed version", "INFO", res.CurrentVersion},
		{"Installation method", "INFO", fmt.Sprintf("%s · %s", res.Installation.Method, res.Installation.ResolvedPath)},
		{"Architecture", "INFO", fmt.Sprintf("%s/%s", res.Installation.OS, res.Installation.Arch)},
	}
	if res.AvailableVersion != "" {
		detail := res.AvailableVersion
		if res.Source != "" {
			detail += " · " + res.Source
		}
		if res.MetadataCached {
			detail += " (cached metadata)"
		}
		rows = append(rows, []string{"Available version", updateStatusBadge(res.Status), detail})
	}
	if res.ReleaseSummary != "" || res.ReleaseNotesURL != "" {
		summary := res.ReleaseSummary
		if res.ReleaseNotesURL != "" {
			if summary != "" {
				summary += " · "
			}
			summary += res.ReleaseNotesURL
		}
		rows = append(rows, []string{"Release notes", "INFO", summary})
	}

	overview := report.TerminalSection{
		Title: "Installation & Update Status",
		Table: &report.TerminalTable{
			Headers:   []string{"Property", "State", "Detail"},
			Rows:      rows,
			StatusCol: 1,
		},
	}

	sections := []report.TerminalSection{overview}

	if len(res.Warnings) > 0 {
		warnSection := report.TerminalSection{Title: "Warnings"}
		for _, w := range res.Warnings {
			warnSection.Items = append(warnSection.Items, report.TerminalItem{Status: "UNAVAILABLE", Title: w})
		}
		sections = append(sections, warnSection)
	}

	if len(res.PlannedCommands) > 0 && (dryRun || res.UpdateAvailable) {
		planTitle := "Planned operation"
		if dryRun {
			planTitle = "Planned operation (dry-run)"
		}
		plan := report.TerminalSection{Title: planTitle}
		for _, cmd := range res.PlannedCommands {
			plan.Items = append(plan.Items, report.TerminalItem{Title: cmd, Copyable: true})
		}
		sections = append(sections, plan)
	}

	if res.NextStep != "" {
		sections = append(sections, report.TerminalSection{
			Title: "Next step",
			Items: []report.TerminalItem{{Title: res.NextStep}},
		})
	}
	return sections
}

func updateSummaryLine(res update.CheckResult) string {
	if res.Detail != "" {
		return res.Detail
	}
	return string(res.Status)
}

func updateStatusBadge(status update.Status) string {
	switch status {
	case update.StatusUpToDate:
		return "PASS"
	case update.StatusUpdateAvailable:
		return "CHANGED"
	case update.StatusHeld, update.StatusLocked, update.StatusUnavailable:
		return "UNAVAILABLE"
	default:
		return "FAIL"
	}
}

func isTerminalInput(c *cobra.Command) bool {
	if !interactive(c) {
		return false
	}
	in, ok := c.InOrStdin().(*os.File)
	if !ok {
		return false
	}
	_, tty := terminalWidth(in)
	return tty
}

func promptConfirm(c *cobra.Command, prompt string) (bool, error) {
	if _, err := fmt.Fprint(c.OutOrStdout(), prompt); err != nil {
		return false, err
	}
	reader := bufio.NewReader(c.InOrStdin())
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

func nonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
