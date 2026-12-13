package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/vuln"
	"github.com/spf13/cobra"
)

func dbCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "db",
		Short: "Manage LASA's local offline package vulnerability advisory database",
	}
	root.AddCommand(dbUpdateCommand(), dbStatusCommand())
	return root
}

func dbUpdateCommand() *cobra.Command {
	var dest, source, format string
	var ecosystems, vendorFeeds []string
	var skipOSV, allowPartial bool
	c := &cobra.Command{
		Use:     "update",
		Short:   "Download and atomically verify official distribution advisories for offline scans",
		Example: "  lasa db update\n  lasa db update --ecosystems Ubuntu,Debian\n  lasa db update --vendor-feed debian-security-tracker=https://security-tracker.debian.org/tracker/data/json\n  lasa db update --output /var/cache/lasa/vulndb.json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			if dest == "" {
				dest = vuln.DefaultDBPath()
			}
			var parsedFeeds []vuln.VendorFeedConfig
			for _, raw := range vendorFeeds {
				name, feedURL, ok := strings.Cut(raw, "=")
				if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(feedURL) == "" {
					return failure("CONFIG_INVALID", "validate", "--vendor-feed", fmt.Errorf("expected adapter=https://url, got %q", raw))
				}
				parsedFeeds = append(parsedFeeds, vuln.VendorFeedConfig{
					AdapterName: strings.TrimSpace(name),
					URL:         strings.TrimSpace(feedURL),
				})
			}
			db, err := vuln.UpdateDB(c.Context(), vuln.FetchOptions{
				BaseURL:      source,
				DestPath:     dest,
				Ecosystems:   ecosystems,
				SkipOSV:      skipOSV,
				VendorFeeds:  parsedFeeds,
				AllowPartial: allowPartial,
			})
			if err != nil {
				return failure("DB_UPDATE_FAILED", "update", dest, err)
			}
			if format == "json" {
				payload := map[string]any{
					"schema":         db.SchemaVersion,
					"path":           dest,
					"source":         db.Source,
					"trust_model":    db.TrustModel,
					"updated_at":     db.UpdatedAt,
					"ecosystems":     db.Ecosystems,
					"advisory_count": len(db.Advisories),
				}
				b, err := json.MarshalIndent(payload, "", "  ")
				if err != nil {
					return err
				}
				return write(c, b, "")
			}
			sections := []report.TerminalSection{{
				Title: "Offline vulnerability database updated",
				Items: []report.TerminalItem{
					{Status: "PASS", Title: "Path", Detail: dest},
					{Status: "INFO", Title: "Source", Detail: db.Source},
					{Status: "INFO", Title: "Trust model", Detail: db.TrustModel},
					{Status: "INFO", Title: "Updated", Detail: db.UpdatedAt.Format(time.RFC3339)},
					{Status: "INFO", Title: "Advisories", Detail: fmt.Sprintf("%d across %d ecosystem(s)", len(db.Advisories), len(db.Ecosystems))},
				},
			}}
			return show(c, "Vulnerability DB Update", fmt.Sprintf("%d advisories saved", len(db.Advisories)), sections...)
		},
	}
	c.Flags().StringVar(&dest, "output", "", "destination path for local advisory database (default: ~/.cache/lasa/vulndb.json)")
	c.Flags().StringVar(&source, "source", vuln.OSVBaseURL, "HTTPS base URL for official OSV distribution bundles")
	c.Flags().StringSliceVar(&ecosystems, "ecosystems", nil, "comma-separated distribution ecosystems to download (default: all supported Linux distributions)")
	c.Flags().StringArrayVar(&vendorFeeds, "vendor-feed", nil, "authoritative vendor advisory feed as adapter=url (e.g. debian-security-tracker=https://...)")
	c.Flags().BoolVar(&skipOSV, "skip-osv", false, "skip OSV bundle download and use only explicitly configured --vendor-feed sources")
	c.Flags().BoolVar(&allowPartial, "allow-partial", false, "save database with explicit feed_errors if one optional feed fails")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	return c
}

func dbStatusCommand() *cobra.Command {
	var path, format, trustedPubKey string
	c := &cobra.Command{
		Use:     "status",
		Short:   "Inspect local offline vulnerability database availability and freshness",
		Example: "  lasa db status\n  lasa db status --format json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			if path == "" {
				path = vuln.DefaultDBPath()
			}
			var db *vuln.AdvisoryDB
			var loadErr error
			keyHex := trustedPubKey
			if keyHex == "" {
				keyHex = os.Getenv("LASA_VULN_PUBKEY")
			}
			if keyHex != "" {
				pk, kerr := vuln.ParseTrustedEd25519KeyHex(keyHex)
				if kerr != nil {
					loadErr = kerr
				} else {
					db, loadErr = vuln.LoadDBWithTrust(path, pk)
				}
			} else {
				db, loadErr = vuln.LoadDB(path)
			}
			st := vuln.EvaluateStatus(db, loadErr, "", "", time.Now().UTC(), vuln.DefaultMaxAge)
			if format == "json" {
				payload := map[string]any{
					"path":   path,
					"status": st,
				}
				if db != nil {
					payload["ecosystems"] = db.Ecosystems
				}
				b, err := json.MarshalIndent(payload, "", "  ")
				if err != nil {
					return err
				}
				return write(c, b, "")
			}
			badge := "PASS"
			if !st.Available {
				badge = "WARN"
			} else if st.Stale {
				badge = "WARN"
			}
			items := []report.TerminalItem{
				{Status: badge, Title: "Database path", Detail: path},
				{Status: "INFO", Title: "Status", Detail: st.Reason},
			}
			if st.Available {
				items = append(items,
					report.TerminalItem{Status: "INFO", Title: "Updated", Detail: fmt.Sprintf("%s (%d hours ago)", st.UpdatedAt.Format(time.RFC3339), st.AgeHours)},
					report.TerminalItem{Status: "INFO", Title: "Advisories", Detail: fmt.Sprintf("%d", st.AdvisoryCount)},
				)
				if db != nil && len(db.Ecosystems) > 0 {
					items = append(items, report.TerminalItem{Status: "INFO", Title: "Ecosystems", Detail: strings.Join(db.Ecosystems, ", ")})
				}
			}
			return show(c, "Vulnerability DB Status", st.Reason, report.TerminalSection{Title: "Local advisory cache", Items: items})
		},
	}
	c.Flags().StringVar(&path, "input", "", "path to local advisory database (default: ~/.cache/lasa/vulndb.json)")
	c.Flags().StringVar(&trustedPubKey, "trusted-pubkey", "", "optional 64-hex Ed25519 publisher public key to enforce signed_manifest verification")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	return c
}
