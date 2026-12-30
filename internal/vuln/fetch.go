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
	"os"
	"sort"
	"strings"
	"time"
)

const (
	// OSVBaseURL is the official Google-hosted OSV open-source advisory bundle endpoint.
	OSVBaseURL                    = "https://osv-vulnerabilities.storage.googleapis.com"
	maxZipDownload                = 128 << 20 // 128 MiB per ecosystem archive
	maxAggregateDecompressedBytes = 512 << 20 // 512 MiB total decompressed bytes per archive (zip-bomb defense)
	maxZipEntries                 = 200000
	maxEntryJSONBytes             = 4 << 20
	maxAdvisoriesPerArchive       = 500000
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

// VendorFeedConfig configures an authoritative vendor advisory feed fetched
// during explicit `lasa db update` runs and merged with vendor precedence.
type VendorFeedConfig struct {
	AdapterName string
	URL         string
}

// FetchOptions configures explicit `lasa db update` downloads.
type FetchOptions struct {
	BaseURL        string
	DestPath       string
	Ecosystems     []string
	SkipOSV        bool
	VendorFeeds    []VendorFeedConfig
	Client         *http.Client
	Now            func() time.Time
	AllowRollback  bool
	AllowPartial   bool
	MaxParseTime   time.Duration
	MaxDecompBytes int64
}

// ParseStats tracks OSV archive parsing quality so partial/corrupted feeds are
// never silently treated as completely healthy.
type ParseStats struct {
	InvalidRecords    int
	UnsupportedRanges int
	WithdrawnCount    int
	DuplicateCount    int
	DecompressedBytes int64
}

// UpdateDB downloads official distribution advisory bundles from OSV, parses
// them into a normalized local offline AdvisoryDB with zip-bomb protection,
// deduplication, and rollback protection, and saves it atomically with a
// SHA-256 integrity sidecar. This function is ONLY invoked by `lasa db update`,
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
	if opts.SkipOSV {
		ecos = nil
	} else if len(ecos) == 0 {
		ecos = SupportedOSVEcosystems
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many HTTP redirects")
				}
				if req.URL.Scheme != "https" && req.URL.Hostname() != "127.0.0.1" && req.URL.Hostname() != "localhost" {
					return fmt.Errorf("refusing redirect to non-HTTPS URL %q", req.URL.String())
				}
				return nil
			},
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	now := nowFn().UTC()
	trustModel := "https_transport"
	if u.Scheme != "https" {
		trustModel = "local_integrity"
	}

	db := &AdvisoryDB{
		SchemaVersion:      DBSchemaVersion,
		Source:             baseURL,
		TrustModel:         trustModel,
		UpdatedAt:          now,
		EcosystemUpdatedAt: map[string]time.Time{},
	}
	ecoSet := map[string]struct{}{}
	seenAdv := map[string]struct{}{}

	for _, eco := range ecos {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		feedURL := fmt.Sprintf("%s/%s/all.zip", baseURL, url.PathEscape(eco))
		advs, seenEcos, stats, ferr := fetchOSVZip(ctx, client, feedURL, eco, opts.MaxDecompBytes, opts.MaxParseTime)
		if ferr != nil {
			if !opts.AllowPartial {
				return nil, fmt.Errorf("fetch %s advisories: %w", eco, ferr)
			}
			db.FeedErrors = append(db.FeedErrors, fmt.Sprintf("%s: %v", eco, ferr))
			continue
		}
		db.InvalidRecords += stats.InvalidRecords
		db.UnsupportedRanges += stats.UnsupportedRanges
		db.WithdrawnCount += stats.WithdrawnCount
		db.DuplicateCount += stats.DuplicateCount
		db.EcosystemUpdatedAt[eco] = now
		for _, a := range advs {
			k := a.ID + "|" + a.Ecosystem + "|" + strings.ToLower(a.Package)
			if _, dup := seenAdv[k]; dup {
				db.DuplicateCount++
				continue
			}
			seenAdv[k] = struct{}{}
			db.Advisories = append(db.Advisories, a)
		}
		ecoSet[eco] = struct{}{}
		for _, se := range seenEcos {
			ecoSet[se] = struct{}{}
		}
	}

	for e := range ecoSet {
		db.Ecosystems = append(db.Ecosystems, e)
	}
	sort.Strings(db.Ecosystems)

	// Fetch and merge explicitly configured distribution-native vendor feeds with
	// vendor precedence over generic OSV advisories.
	if len(opts.VendorFeeds) > 0 {
		adaptersByName := map[string]SourceAdapter{}
		for _, ad := range RegisteredVendorAdapters() {
			adaptersByName[ad.Name()] = ad
		}
		var vendorRecs []VendorAdvisoryRecord
		for _, vf := range opts.VendorFeeds {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			ad, ok := adaptersByName[vf.AdapterName]
			if !ok {
				if !opts.AllowPartial {
					return nil, fmt.Errorf("unknown vendor advisory adapter %q", vf.AdapterName)
				}
				db.FeedErrors = append(db.FeedErrors, fmt.Sprintf("unknown adapter %s", vf.AdapterName))
				continue
			}
			vu, perr := url.Parse(vf.URL)
			if perr != nil || (vu.Scheme != "https" && vu.Hostname() != "127.0.0.1" && vu.Hostname() != "localhost") {
				return nil, fmt.Errorf("vendor advisory URL must use HTTPS: %q", vf.URL)
			}
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, vf.URL, nil)
			if rerr != nil {
				return nil, rerr
			}
			req.Header.Set("User-Agent", "lasa-vulndb-updater")
			resp, derr := client.Do(req)
			if derr != nil {
				if !opts.AllowPartial {
					return nil, fmt.Errorf("fetch vendor feed %s: %w", vf.AdapterName, derr)
				}
				db.FeedErrors = append(db.FeedErrors, fmt.Sprintf("%s: %v", vf.AdapterName, derr))
				continue
			}
			body, rerr2 := io.ReadAll(io.LimitReader(resp.Body, maxVendorFeedBytes+1))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || rerr2 != nil || len(body) > maxVendorFeedBytes {
				if !opts.AllowPartial {
					return nil, fmt.Errorf("vendor feed %s HTTP %d (readErr=%v)", vf.AdapterName, resp.StatusCode, rerr2)
				}
				db.FeedErrors = append(db.FeedErrors, fmt.Sprintf("%s: HTTP %d", vf.AdapterName, resp.StatusCode))
				continue
			}
			recs, parseErr := ad.Parse(body)
			if parseErr != nil {
				if !opts.AllowPartial {
					return nil, fmt.Errorf("parse vendor feed %s: %w", vf.AdapterName, parseErr)
				}
				db.FeedErrors = append(db.FeedErrors, fmt.Sprintf("%s: %v", vf.AdapterName, parseErr))
				continue
			}
			vendorRecs = append(vendorRecs, recs...)
			db.EcosystemUpdatedAt[vf.AdapterName] = now
			ecoSet[ad.Distro()] = struct{}{}
			for _, vr := range recs {
				if vr.Release != "" {
					ecoSet[strings.ToUpper(vr.Distro[:1])+vr.Distro[1:]+":"+vr.Release] = struct{}{}
				}
			}
		}
		if len(vendorRecs) > 0 {
			db.Advisories = MergeVendorPrecedence(db.Advisories, vendorRecs)
		}
		db.Ecosystems = nil
		for e := range ecoSet {
			db.Ecosystems = append(db.Ecosystems, e)
		}
		sort.Strings(db.Ecosystems)
	}

	if opts.DestPath != "" {
		if err := saveDBAtomic(opts.DestPath, db, opts.AllowRollback); err != nil {
			return nil, err
		}
	}
	return db, nil
}

func fetchOSVZip(ctx context.Context, client *http.Client, feedURL, eco string, maxDecomp int64, maxParse time.Duration) ([]Advisory, []string, ParseStats, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, nil, ParseStats{}, err
	}
	req.Header.Set("User-Agent", "lasa-vulndb-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, ParseStats{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, ParseStats{}, fmt.Errorf("HTTP %d from %s", resp.StatusCode, feedURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxZipDownload+1))
	if err != nil {
		return nil, nil, ParseStats{}, err
	}
	if int64(len(data)) > maxZipDownload {
		return nil, nil, ParseStats{}, fmt.Errorf("advisory archive exceeds %d-byte limit", maxZipDownload)
	}
	return ParseOSVZipWithStats(ctx, data, eco, maxDecomp, maxParse)
}

// ParseOSVZip extracts normalized Advisories from an OSV all.zip archive with
// strict zip-bomb bounds.
func ParseOSVZip(data []byte, defaultEco string) ([]Advisory, []string, error) {
	advs, ecos, _, err := ParseOSVZipWithStats(context.Background(), data, defaultEco, 0, 0)
	return advs, ecos, err
}

// ParseOSVZipWithStats parses an OSV zip archive while enforcing aggregate
// decompression limits, entry count limits, parsing deadlines, and returning
// explicit invalid/unsupported/withdrawn record statistics.
func ParseOSVZipWithStats(ctx context.Context, data []byte, defaultEco string, maxDecomp int64, maxParse time.Duration) ([]Advisory, []string, ParseStats, error) {
	if maxDecomp <= 0 {
		maxDecomp = maxAggregateDecompressedBytes
	}
	if maxParse > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, maxParse)
		defer cancel()
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, ParseStats{}, fmt.Errorf("open OSV zip: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, nil, ParseStats{}, fmt.Errorf("OSV zip entry count %d exceeds limit %d", len(zr.File), maxZipEntries)
	}

	var out []Advisory
	var stats ParseStats
	ecoSet := map[string]struct{}{}
	seenIdx := map[string]int{}

	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	for _, f := range files {
		if ctx.Err() != nil {
			return out, nil, stats, fmt.Errorf("OSV parse deadline/cancelled: %w", ctx.Err())
		}
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		// Reject unsafe archive paths and symlinks (zip-slip hygiene even though we read in-memory)
		if f.Mode()&os.ModeSymlink != 0 || strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") || strings.HasPrefix(f.Name, `\`) {
			stats.InvalidRecords++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			stats.InvalidRecords++
			continue
		}
		remain := maxDecomp - stats.DecompressedBytes
		if remain < 0 {
			_ = rc.Close()
			return nil, nil, stats, fmt.Errorf("aggregate decompressed size exceeds %d-byte limit", maxDecomp)
		}
		readCap := int64(maxEntryJSONBytes)
		if remain < readCap {
			readCap = remain
		}
		raw, rerr := io.ReadAll(io.LimitReader(rc, readCap+1))
		_ = rc.Close()
		stats.DecompressedBytes += int64(len(raw))
		if stats.DecompressedBytes > maxDecomp {
			return nil, nil, stats, fmt.Errorf("aggregate decompressed size exceeds %d-byte limit", maxDecomp)
		}
		if rerr != nil || int64(len(raw)) > maxEntryJSONBytes {
			stats.InvalidRecords++
			continue
		}
		advs, recStats := parseOSVRecordWithStats(raw, defaultEco)
		stats.InvalidRecords += recStats.InvalidRecords
		stats.UnsupportedRanges += recStats.UnsupportedRanges
		stats.WithdrawnCount += recStats.WithdrawnCount
		for _, a := range advs {
			k := a.ID + "|" + a.Ecosystem + "|" + strings.ToLower(a.Package)
			if idx, dup := seenIdx[k]; dup {
				stats.DuplicateCount++
				out[idx].Ranges = append(out[idx].Ranges, a.Ranges...)
				out[idx].Versions = append(out[idx].Versions, a.Versions...)
				continue
			}
			if len(out) >= maxAdvisoriesPerArchive {
				return nil, nil, stats, fmt.Errorf("advisory count exceeds %d limit", maxAdvisoriesPerArchive)
			}
			seenIdx[k] = len(out)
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
	return out, ecos, stats, nil
}

type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Related   []string `json:"related"`
	Modified  string   `json:"modified"`
	Summary   string   `json:"summary"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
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
		Versions []string `json:"versions"`
		Ranges   []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Severity string `json:"severity"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

func parseOSVRecordWithStats(raw []byte, defaultEco string) ([]Advisory, ParseStats) {
	var rec osvRecord
	var st ParseStats
	if err := json.Unmarshal(raw, &rec); err != nil || strings.TrimSpace(rec.ID) == "" {
		st.InvalidRecords++
		return nil, st
	}
	withdrawn := strings.TrimSpace(rec.Withdrawn) != ""
	if withdrawn {
		st.WithdrawnCount++
	}
	var modTime time.Time
	if rec.Modified != "" {
		if t, err := time.Parse(time.RFC3339, rec.Modified); err == nil {
			modTime = t.UTC()
		}
	}
	cvssVec := ""
	for _, s := range rec.Severity {
		if s.Score != "" {
			cvssVec = s.Score
			break
		}
	}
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
			rt := strings.ToUpper(strings.TrimSpace(r.Type))
			if rt == "" {
				rt = "ECOSYSTEM"
			}
			if rt != "ECOSYSTEM" && rt != "SEMVER" {
				st.UnsupportedRanges++
				continue
			}
			var cur *AffectedRange
			lastIntroduced := "0"
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					if cur != nil {
						ranges = append(ranges, *cur)
					}
					lastIntroduced = ev.Introduced
					cur = &AffectedRange{Type: rt, Introduced: ev.Introduced}
				}
				if ev.Fixed != "" {
					if cur == nil {
						cur = &AffectedRange{Type: rt, Introduced: lastIntroduced}
					}
					cur.Fixed = ev.Fixed
					if fixedSummary == "" {
						fixedSummary = ev.Fixed
					}
					ranges = append(ranges, *cur)
					cur = nil
				} else if ev.LastAffected != "" {
					if cur == nil {
						cur = &AffectedRange{Type: rt, Introduced: lastIntroduced}
					}
					cur.LastAffected = ev.LastAffected
					ranges = append(ranges, *cur)
					cur = nil
				} else if ev.Limit != "" {
					if cur == nil {
						cur = &AffectedRange{Type: rt, Introduced: lastIntroduced}
					}
					cur.Limit = ev.Limit
					ranges = append(ranges, *cur)
					cur = nil
				}
			}
			if cur != nil {
				ranges = append(ranges, *cur)
			}
		}
		sev := aff.EcosystemSpecific.Severity
		sevSrc := "OSV/ecosystem"
		if sev == "" {
			sev = rec.DatabaseSpecific.Severity
			sevSrc = "OSV/database"
		}
		if sev == "" {
			sev = "unknown"
		}
		out = append(out, Advisory{
			ID:             rec.ID,
			Aliases:        rec.Aliases,
			Related:        rec.Related,
			Modified:       modTime,
			Ecosystem:      eco,
			Distro:         distro,
			Release:        rel,
			Package:        pkg,
			Ranges:         ranges,
			Versions:       aff.Versions,
			FixedVersion:   fixedSummary,
			Severity:       normalizeSeverity(sev),
			SeveritySource: sevSrc,
			CVSSVector:     cvssVec,
			AdvisorySource: "OSV/" + eco,
			Summary:        rec.Summary,
			References:     refs,
			Withdrawn:      withdrawn,
		})
	}
	return out, st
}
