package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

type controlCatalogEntry struct {
	ID           string   `json:"id"`
	Version      string   `json:"version"`
	Title        string   `json:"title"`
	Domain       string   `json:"domain"`
	Severity     string   `json:"severity"`
	MandatoryIn  []string `json:"mandatory_in"`
	Expected     string   `json:"expected"`
	Explanation  string   `json:"explanation"`
	Impact       string   `json:"impact"`
	Remediation  string   `json:"remediation"`
	Verification string   `json:"verification"`
	References   []string `json:"references,omitempty"`
	Limitations  []string `json:"limitations,omitempty"`
}

func controlsCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "controls",
		Short: "Inspect LASA's built-in Linux security control catalog",
	}
	var domainFilter, baselineFilter, format string
	list := &cobra.Command{
		Use:     "list",
		Short:   "List implemented security controls, domains, and baseline requirements",
		Example: "  lasa controls list\n  lasa controls list --domain kernel\n  lasa controls list --baseline wsl --format json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			specs := assessment.Catalog()
			var entries []controlCatalogEntry
			for _, s := range specs {
				if domainFilter != "" && !strings.EqualFold(s.Domain, domainFilter) {
					continue
				}
				if baselineFilter != "" && !s.IsMandatory(strings.ToLower(baselineFilter)) {
					continue
				}
				entries = append(entries, controlCatalogEntry{
					ID:           s.ID,
					Version:      s.Version,
					Title:        s.Title,
					Domain:       s.Domain,
					Severity:     s.Severity,
					MandatoryIn:  s.MandatoryIn,
					Expected:     s.Expected,
					Explanation:  s.Explanation,
					Impact:       s.Impact,
					Remediation:  s.Remediation,
					Verification: s.Verification,
					References:   s.References,
					Limitations:  s.Limitations,
				})
			}
			if format == "json" {
				b, err := json.MarshalIndent(map[string]any{
					"schema":   "lasa.controls/v1",
					"count":    len(entries),
					"controls": entries,
				}, "", "  ")
				if err != nil {
					return err
				}
				return write(c, b, "")
			}
			if !interactive(c) {
				var sb strings.Builder
				for _, e := range entries {
					fmt.Fprintf(&sb, "%s\t%s\t%s\t%s\n", e.ID, e.Domain, e.Severity, e.Title)
				}
				return write(c, []byte(strings.TrimRight(sb.String(), "\n")), "")
			}
			items := make([]report.TerminalItem, 0, len(entries))
			for _, e := range entries {
				items = append(items, report.TerminalItem{
					Status: strings.ToUpper(e.Severity),
					Title:  fmt.Sprintf("%s  %s", e.ID, e.Title),
					Detail: fmt.Sprintf("domain=%s · expected: %s · baselines: %s", e.Domain, e.Expected, strings.Join(e.MandatoryIn, ",")),
				})
			}
			return show(c, "Security Control Catalog", fmt.Sprintf("%d controls", len(entries)), report.TerminalSection{
				Title: "Implemented controls",
				Items: items,
			})
		},
	}
	list.Flags().StringVar(&domainFilter, "domain", "", "filter controls by security domain (e.g. kernel, ssh, auth, wsl)")
	list.Flags().StringVar(&baselineFilter, "baseline", "", "filter to controls mandatory in a baseline (general, workstation, server, hardened, container, wsl)")
	list.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	root.AddCommand(list)
	return root
}
