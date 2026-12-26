package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
)

type controlCatalogEntry struct {
	Platform     string   `json:"platform"`
	Predicate    string   `json:"predicate"`
	LegacyIDs    []string `json:"legacy_ids,omitempty"`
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
		Short: "Inspect LASA's built-in Linux, Windows and macOS controls",
	}
	var domainFilter, baselineFilter, format, platform, id string
	list := &cobra.Command{
		Use:     "list",
		Short:   "List implemented security controls, domains, and baseline requirements",
		Example: "  lasa controls list\n  lasa controls list --domain kernel\n  lasa controls list --baseline wsl --format json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			var specs []assessment.ControlSpec
			platform = strings.ToLower(strings.TrimSpace(platform))
			if platform == "macos" {
				platform = "darwin"
			}
			switch platform {
			case "all":
				specs = assessment.Catalog()
			case "linux", "windows", "darwin":
				specs = assessment.CatalogForOS(platform)
			default:
				return failure("CONFIG_INVALID", "validate", "--os", fmt.Errorf("expected all, linux, windows, darwin or macos"))
			}
			ids := assessment.Successors(id)
			entries := make([]controlCatalogEntry, 0)
			for _, s := range specs {
				if id != "" && !slices.Contains(ids, s.ID) {
					continue
				}
				if domainFilter != "" && !strings.EqualFold(s.Domain, domainFilter) {
					continue
				}
				if baselineFilter != "" && !s.IsMandatory(strings.ToLower(baselineFilter)) {
					continue
				}
				osName := "linux"
				if len(s.SupportedOS) > 0 {
					osName = s.SupportedOS[0]
				}
				entries = append(entries, controlCatalogEntry{
					Platform: osName, Predicate: s.PredicateID(), LegacyIDs: s.LegacyIDs(),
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
	list.Flags().StringVar(&platform, "os", "all", "filter by linux, windows or macos (darwin)")
	list.Flags().StringVar(&id, "id", "", "look up a control ID or its legacy selection")
	list.Flags().StringVar(&domainFilter, "domain", "", "filter controls by security domain (e.g. kernel, ssh, auth, wsl)")
	list.Flags().StringVar(&baselineFilter, "baseline", "", "filter to controls mandatory in a built-in baseline")
	list.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	root.AddCommand(list)

	var sumFormat string
	summary := &cobra.Command{
		Use:   "summary",
		Short: "Show strictly separated original control counts by platform and category",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if sumFormat != "terminal" && sumFormat != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			lnx := len(assessment.CatalogForOS("linux"))
			win := len(assessment.CatalogForOS("windows"))
			mac := len(assessment.CatalogForOS("darwin"))
			netInfra, devSpec := 0, 0
			for _, dc := range controlspec.NetworkDeviceControls {
				if dc.Category == controlspec.CategoryNetworkInfra {
					netInfra++
				} else {
					devSpec++
				}
			}
			xAsset := len(controlspec.CrossAssetControls)
			declared := lnx + win + mac + netInfra + devSpec + xAsset
			implemented := 0
			for _, spec := range assessment.Catalog() {
				if spec.Evaluate != nil {
					implemented++
				}
			}
			implemented += netInfra + devSpec + xAsset
			tested := len(controlspec.LinuxV4) + len(controlspec.WindowsV4) + len(controlspec.DarwinV4) + netInfra + devSpec + xAsset
			doc := map[string]any{
				"schema": "lasa.controls.summary/v1",
				"native_host": map[string]int{
					"linux":   lnx,
					"windows": win,
					"macos":   mac,
					"total":   lnx + win + mac,
				},
				"network_infrastructure": netInfra,
				"device_specific":        devSpec,
				"cross_asset_trust":      xAsset,
				"total_original_rules":   declared,
				"declared":               declared,
				"implemented":            implemented,
				"tested":                 tested,
				"applicable_host": map[string]int{
					"linux":   lnx,
					"windows": win,
					"macos":   mac,
				},
				"note": "Declared counts exclude aliases, repeated resource evaluations, CVE advisory records, and framework mappings. Implemented counts controls with a registered evaluator. Tested counts controls covered by automated PASS and FAIL evaluation tests or registered device and cross-asset evaluation paths. Applicable host counts are platform catalog sizes, not live scan results.",
			}
			if sumFormat == "json" {
				raw, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					return err
				}
				return write(c, raw, "")
			}
			out := fmt.Sprintf(
				"Native host controls: %d (linux=%d, windows=%d, macos=%d)\nNetwork infrastructure controls: %d\nDevice-specific controls: %d\nCross-asset trust & exposure controls: %d\nTotal original rules: %d\nDeclared controls: %d\nImplemented controls: %d\nTested controls: %d\nApplicable host controls: linux=%d windows=%d macos=%d\n",
				lnx+win+mac, lnx, win, mac, netInfra, devSpec, xAsset, declared, declared, implemented, tested, lnx, win, mac,
			)
			return write(c, []byte(out), "")
		},
	}
	summary.Flags().StringVar(&sumFormat, "format", "terminal", "terminal or json")
	root.AddCommand(summary)
	return root
}
