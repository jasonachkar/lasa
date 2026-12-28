package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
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

func resolveDBPlatform(platform string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "", "linux":
		return "linux", nil
	case "windows":
		return "windows", nil
	case "macos", "darwin":
		return "darwin", nil
	case "auto":
		switch runtime.GOOS {
		case "windows":
			return "windows", nil
		case "darwin":
			return "darwin", nil
		default:
			return "linux", nil
		}
	default:
		return "", fmt.Errorf("expected linux, windows, macos, or auto (got %q)", platform)
	}
}

func dbUpdateCommand() *cobra.Command {
	var dest, source, format, platform string
	var ecosystems, vendorFeeds []string
	var skipOSV, allowPartial, threatIntel bool
	var maxReleases int
	c := &cobra.Command{
		Use:     "update",
		Short:   "Download and atomically verify official distribution advisories for offline scans",
		Example: "  lasa db update\n  lasa db update --ecosystems Ubuntu,Debian\n  lasa db update --platform windows\n  lasa db update --platform macos\n  lasa db update --threat-intel\n  lasa db update --vendor-feed debian-security-tracker=https://security-tracker.debian.org/tracker/data/json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			if threatIntel {
				dir := ""
				if dest != "" {
					dir = filepath.Dir(dest)
				}
				got, err := vuln.UpdateThreatIntel(c.Context(), vuln.IntelFetchOptions{DestDir: dir})
				if err != nil {
					return failure("DB_UPDATE_FAILED", "update", "threat intelligence", err)
				}
				if format == "json" {
					b, err := json.MarshalIndent(got, "", "  ")
					if err != nil {
						return err
					}
					return write(c, b, "")
				}
				return show(c, "Threat Intelligence Update", "KEV and EPSS saved", report.TerminalSection{Title: "Offline threat intelligence updated", Items: []report.TerminalItem{
					{Status: "PASS", Title: "CISA KEV", Detail: fmt.Sprintf("%d entries, released %s", got.KEVCount, got.KEVDate.Format(time.DateOnly))},
					{Status: "PASS", Title: "FIRST EPSS", Detail: fmt.Sprintf("%d scores, scored %s", got.EPSSCount, got.EPSSDate.Format(time.DateOnly))},
				}})
			}
			plat, perr := resolveDBPlatform(platform)
			if perr != nil {
				return failure("CONFIG_INVALID", "validate", "--platform", perr)
			}
			if plat == "windows" {
				if dest == "" {
					dest = vuln.WindowsDefaultDBPath()
				}
				feedBase := source
				if feedBase == vuln.OSVBaseURL {
					feedBase = vuln.MSRCBaseURL
				}
				db, err := vuln.UpdateWindowsDB(c.Context(), vuln.WindowsFetchOptions{
					BaseURL:      feedBase,
					DestPath:     dest,
					MaxReleases:  maxReleases,
					AllowPartial: allowPartial,
				})
				if err != nil {
					return failure("DB_UPDATE_FAILED", "update", dest, err)
				}
				return renderCrossPlatformDBUpdate(c, format, "windows", dest, db.SchemaVersion, db.Source, db.TrustModel, db.UpdatedAt, len(db.Advisories))
			}
			if plat == "darwin" {
				if dest == "" {
					dest = vuln.AppleDefaultDBPath()
				}
				feedURL := source
				if feedURL == vuln.OSVBaseURL {
					feedURL = vuln.AppleGDMFURL
				}
				db, err := vuln.UpdateAppleDB(c.Context(), vuln.AppleFetchOptions{
					FeedURL:  feedURL,
					DestPath: dest,
				})
				if err != nil {
					return failure("DB_UPDATE_FAILED", "update", dest, err)
				}
				return renderCrossPlatformDBUpdate(c, format, "macos", dest, db.SchemaVersion, db.Source, db.TrustModel, db.UpdatedAt, len(db.Advisories))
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
	c.Flags().StringVar(&dest, "output", "", "destination path for local advisory database")
	c.Flags().StringVar(&platform, "platform", "linux", "target platform advisory database: linux, windows, macos, or auto")
	c.Flags().IntVar(&maxReleases, "max-releases", 6, "maximum recent monthly MSRC CVRF releases to fetch for --platform windows (1-24)")
	c.Flags().StringVar(&source, "source", vuln.OSVBaseURL, "HTTPS feed URL (default: OSV for linux, MSRC CVRF v3.0 for windows, Apple GDMF for macos)")
	c.Flags().StringSliceVar(&ecosystems, "ecosystems", nil, "comma-separated distribution ecosystems to download (default: all supported Linux distributions)")
	c.Flags().StringArrayVar(&vendorFeeds, "vendor-feed", nil, "authoritative vendor advisory feed as adapter=url (e.g. debian-security-tracker=https://...)")
	c.Flags().BoolVar(&skipOSV, "skip-osv", false, "skip OSV bundle download and use only explicitly configured --vendor-feed sources")
	c.Flags().BoolVar(&allowPartial, "allow-partial", false, "save database with explicit feed_errors if one optional feed fails")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	c.Flags().BoolVar(&threatIntel, "threat-intel", false, "download CISA KEV and FIRST EPSS prioritization data instead of advisories (--output names the advisory database they sit beside)")
	return c
}

func renderCrossPlatformDBUpdate(c *cobra.Command, format, plat, dest, schema, source, trust string, updated time.Time, count int) error {
	if format == "json" {
		payload := map[string]any{
			"platform":       plat,
			"schema":         schema,
			"path":           dest,
			"source":         source,
			"trust_model":    trust,
			"updated_at":     updated,
			"advisory_count": count,
		}
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		return write(c, b, "")
	}
	sections := []report.TerminalSection{{
		Title: fmt.Sprintf("Offline %s vulnerability database updated", plat),
		Items: []report.TerminalItem{
			{Status: "PASS", Title: "Path", Detail: dest},
			{Status: "INFO", Title: "Source", Detail: source},
			{Status: "INFO", Title: "Trust model", Detail: trust},
			{Status: "INFO", Title: "Updated", Detail: updated.Format(time.RFC3339)},
			{Status: "INFO", Title: "Advisories", Detail: fmt.Sprintf("%d", count)},
		},
	}}
	return show(c, "Vulnerability DB Update", fmt.Sprintf("%d advisories saved", count), sections...)
}

func dbStatusCommand() *cobra.Command {
	var path, format, trustedPubKey, platform string
	c := &cobra.Command{
		Use:     "status",
		Short:   "Inspect local offline vulnerability database availability and freshness",
		Example: "  lasa db status\n  lasa db status --platform windows\n  lasa db status --platform macos --format json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if format != "terminal" && format != "json" {
				return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("expected terminal or json"))
			}
			plat, perr := resolveDBPlatform(platform)
			if perr != nil {
				return failure("CONFIG_INVALID", "validate", "--platform", perr)
			}
			if plat == "windows" || plat == "darwin" {
				return runCrossPlatformDBStatus(c, plat, path, format)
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
	c.Flags().StringVar(&path, "input", "", "path to local advisory database")
	c.Flags().StringVar(&platform, "platform", "linux", "target platform advisory database: linux, windows, macos, or auto")
	c.Flags().StringVar(&trustedPubKey, "trusted-pubkey", "", "optional 64-hex Ed25519 publisher public key to enforce signed_manifest verification")
	c.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	return c
}

func runCrossPlatformDBStatus(c *cobra.Command, plat, path, format string) error {
	now := time.Now().UTC()
	var st domain.VulnDBStatus
	if plat == "windows" {
		if path == "" {
			path = vuln.WindowsDefaultDBPath()
		}
		db, err := vuln.LoadWindowsAdvisoryDB(path)
		if err != nil {
			st = domain.VulnDBStatus{Available: false, Reason: fmt.Sprintf("windows advisory database unavailable: %v", err)}
		} else {
			rep := vuln.MatchWindows(vuln.WindowsHostInventory{OSVersion: "10.0.22631.1", Now: now}, db)
			st = rep.DBStatus
		}
	} else {
		if path == "" {
			path = vuln.AppleDefaultDBPath()
		}
		db, err := vuln.LoadAppleAdvisoryDB(path)
		if err != nil {
			st = domain.VulnDBStatus{Available: false, Reason: fmt.Sprintf("apple advisory database unavailable: %v", err)}
		} else {
			rep := vuln.MatchMacOS(vuln.MacOSHostInventory{ProductVersion: "15.0", BuildVersion: "24A335", Now: now}, db)
			st = rep.DBStatus
		}
	}
	if format == "json" {
		b, err := json.MarshalIndent(map[string]any{"platform": plat, "path": path, "status": st}, "", "  ")
		if err != nil {
			return err
		}
		return write(c, b, "")
	}
	badge := "PASS"
	if !st.Available || st.Stale {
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
	}
	return show(c, "Vulnerability DB Status", st.Reason, report.TerminalSection{Title: fmt.Sprintf("Local %s advisory cache", plat), Items: items})
}
