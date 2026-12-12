package vuln

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// OSVBaseURL is the official Google-hosted OSV open-source advisory bundle endpoint.
	OSVBaseURL        = "https://osv-vulnerabilities.storage.googleapis.com"
	maxZipDownload    = 128 << 20 // 128 MiB per ecosystem archive
	maxZipEntries     = 200000
	maxEntryJSONBytes = 4 << 20
)

// SupportedOSVEcosystems lists free, official Linux distribution advisory
// bundles published by OSV (https://osv.dev).
var SupportedOSVEcosystems = []string{
	"Debian",
	"Ubuntu",
	"Alpine",
	"Red Hat",
	"Rocky Linux",
	"AlmaLinux",
	"SUSE",
	"openSUSE",
}

// FetchOptions configures explicit `lasa db update` downloads.
type FetchOptions struct {
	BaseURL    string
	DestPath   string
	Ecosystems []string
	Client     *http.Client
	Now        func() time.Time
}

// UpdateDB downloads official distribution advisory bundles from OSV, parses
// them into a normalized local offline AdvisoryDB, and saves it atomically with
// a SHA-256 integrity sidecar. This function is ONLY invoked by `lasa db update`,
// never by `lasa scan`.
func UpdateDB(ctx context.Context, opts FetchOptions) (*AdvisoryDB, error) {
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = OSVBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		return nil, fmt.Errorf("vulnerability database feed URL must use HTTPS: %q", baseURL)
	}
	ecos := opts.Ecosystems
	if len(ecos) == 0 {
		ecos = SupportedOSVEcosystems
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	db := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		Source:        baseURL,
		UpdatedAt:     nowFn().UTC(),
	}
	ecoSet := map[string]struct{}{}

	for _, eco := range ecos {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		feedURL := fmt.Sprintf("%s/%s/all.zip", baseURL, url.PathEscape(eco))
		advs, seenEcos, ferr := fetchOSVZip(ctx, client, feedURL, eco)
		if ferr != nil {
			return nil, fmt.Errorf("fetch %s advisories: %w", eco, ferr)
		}
		db.Advisories = append(db.Advisories, advs...)
		ecoSet[eco] = struct{}{}
		for _, se := range seenEcos {
			ecoSet[se] = struct{}{}
		}
	}

	for e := range ecoSet {
		db.Ecosystems = append(db.Ecosystems, e)
	}
	sort.Strings(db.Ecosystems)

	if opts.DestPath != "" {
		if err := SaveDBAtomic(opts.DestPath, db); err != nil {
			return nil, err
		}
	}
	return db, nil
}

func fetchOSVZip(ctx context.Context, client *http.Client, feedURL, eco string) ([]Advisory, []string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "lasa-vulndb-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, feedURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxZipDownload+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > maxZipDownload {
		return nil, nil, fmt.Errorf("advisory archive exceeds %d-byte limit", maxZipDownload)
	}
	return ParseOSVZip(data, eco)
}

// ParseOSVZip extracts normalized Advisories from an OSV all.zip archive with
// strict zip-bomb bounds.
func ParseOSVZip(data []byte, defaultEco string) ([]Advisory, []string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, fmt.Errorf("open OSV zip: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, nil, fmt.Errorf("OSV zip entry count %d exceeds limit %d", len(zr.File), maxZipEntries)
	}
	var out []Advisory
	ecoSet := map[string]struct{}{}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, rerr := io.ReadAll(io.LimitReader(rc, maxEntryJSONBytes+1))
		_ = rc.Close()
		if rerr != nil || int64(len(raw)) > maxEntryJSONBytes {
			continue
		}
		advs := parseOSVRecord(raw, defaultEco)
		for _, a := range advs {
			out = append(out, a)
			if a.Ecosystem != "" {
				ecoSet[a.Ecosystem] = struct{}{}
			}
		}
	}
	var ecos []string
	for e := range ecoSet {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	return out, ecos, nil
}

type osvRecord struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	Summary          string   `json:"summary"`
	Withdrawn        string   `json:"withdrawn"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Severity string `json:"severity"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

func parseOSVRecord(raw []byte, defaultEco string) []Advisory {
	var rec osvRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" {
		return nil
	}
	withdrawn := strings.TrimSpace(rec.Withdrawn) != ""
	var refs []string
	for _, r := range rec.References {
		if r.URL != "" && len(refs) < 4 {
			refs = append(refs, r.URL)
		}
	}
	var out []Advisory
	for _, aff := range rec.Affected {
		pkg := strings.TrimSpace(aff.Package.Name)
		if pkg == "" {
			continue
		}
		eco := strings.TrimSpace(aff.Package.Ecosystem)
		if eco == "" {
			eco = defaultEco
		}
		distro, rel := parseEcosystem(eco)
		var ranges []AffectedRange
		fixedSummary := ""
		for _, r := range aff.Ranges {
			var cur *AffectedRange
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					if cur != nil {
						ranges = append(ranges, *cur)
					}
					cur = &AffectedRange{Introduced: ev.Introduced}
				}
				if ev.Fixed != "" {
					if cur == nil {
						cur = &AffectedRange{Introduced: "0"}
					}
					cur.Fixed = ev.Fixed
					if fixedSummary == "" {
						fixedSummary = ev.Fixed
					}
					ranges = append(ranges, *cur)
					cur = nil
				}
			}
			if cur != nil {
				ranges = append(ranges, *cur)
			}
		}
		if len(ranges) == 0 {
			continue
		}
		sev := aff.EcosystemSpecific.Severity
		sevSrc := "distro-advisory"
		if sev == "" {
			sev = rec.DatabaseSpecific.Severity
			sevSrc = "osv"
		}
		out = append(out, Advisory{
			ID:             rec.ID,
			Aliases:        rec.Aliases,
			Ecosystem:      eco,
			Distro:         distro,
			Release:        rel,
			Package:        pkg,
			Ranges:         ranges,
			FixedVersion:   fixedSummary,
			Severity:       normalizeSeverity(sev),
			SeveritySource: sevSrc,
			AdvisorySource: "OSV/" + eco,
			Summary:        rec.Summary,
			References:     refs,
			Withdrawn:      withdrawn,
		})
	}
	return out
}
