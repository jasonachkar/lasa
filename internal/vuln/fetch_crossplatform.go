package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// MSRCBaseURL is Microsoft's official MSRC CVRF v3.0 API base URL.
	MSRCBaseURL = "https://api.msrc.microsoft.com/cvrf/v3.0"
	// AppleGDMFURL is Apple's official public macOS release metadata feed (GDMF v2 PMV).
	AppleGDMFURL = "https://gdmf.apple.com/v2/pmv"

	defaultMSRCMaxReleases = 6
	maxMSRCMaxReleases     = 24
)

// WindowsFetchOptions configures explicit `lasa db update --platform windows` downloads.
type WindowsFetchOptions struct {
	BaseURL       string
	DestPath      string
	MaxReleases   int
	Client        *http.Client
	Now           func() time.Time
	AllowRollback bool
	AllowPartial  bool
}

// AppleFetchOptions configures explicit `lasa db update --platform macos` downloads.
type AppleFetchOptions struct {
	FeedURL       string
	DestPath      string
	Client        *http.Client
	Now           func() time.Time
	AllowRollback bool
}

func defaultSecureHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many HTTP redirects")
			}
			if !isAllowedFeedURL(req.URL) {
				return fmt.Errorf("refusing redirect to non-HTTPS URL %q", req.URL.String())
			}
			return nil
		},
	}
}

func isAllowedFeedURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	host := u.Hostname()
	return u.Scheme == "http" && (host == "127.0.0.1" || host == "localhost")
}

// SaveWindowsAdvisoryDBAtomic writes a WindowsAdvisoryDB atomically with a
// companion .sha256 integrity sidecar and optional rollback protection.
func SaveWindowsAdvisoryDBAtomic(path string, db *WindowsAdvisoryDB, allowRollback bool) error {
	if db == nil {
		return fmt.Errorf("nil Windows advisory database")
	}
	if strings.TrimSpace(path) == "" {
		path = WindowsDefaultDBPath()
	}
	path = filepath.Clean(path)
	if db.SchemaVersion == "" {
		db.SchemaVersion = WindowsMSRCSchemaVersion
	}
	if db.TrustModel == "" {
		db.TrustModel = "local_integrity"
	}
	if !allowRollback && !db.UpdatedAt.IsZero() {
		if prev, err := LoadWindowsAdvisoryDB(path); err == nil && !prev.UpdatedAt.IsZero() && prev.UpdatedAt.After(db.UpdatedAt) {
			return fmt.Errorf("refusing windows vulnerability database rollback: existing DB updated %s is newer than candidate %s",
				prev.UpdatedAt.UTC().Format(time.RFC3339), db.UpdatedAt.UTC().Format(time.RFC3339))
		}
	}
	raw, err := json.Marshal(db)
	if err != nil {
		return err
	}
	return writeAtomicWithSHA256(path, ".windows-vulndb-*.tmp", raw)
}

// SaveAppleAdvisoryDBAtomic writes an AppleAdvisoryDB atomically with a
// companion .sha256 integrity sidecar and optional rollback protection.
func SaveAppleAdvisoryDBAtomic(path string, db *AppleAdvisoryDB, allowRollback bool) error {
	if db == nil {
		return fmt.Errorf("nil Apple advisory database")
	}
	if strings.TrimSpace(path) == "" {
		path = AppleDefaultDBPath()
	}
	path = filepath.Clean(path)
	if db.SchemaVersion == "" {
		db.SchemaVersion = AppleAdvisorySchemaVersion
	}
	if db.TrustModel == "" {
		db.TrustModel = "local_integrity"
	}
	if !allowRollback && !db.UpdatedAt.IsZero() {
		if prev, err := LoadAppleAdvisoryDB(path); err == nil && !prev.UpdatedAt.IsZero() && prev.UpdatedAt.After(db.UpdatedAt) {
			return fmt.Errorf("refusing apple vulnerability database rollback: existing DB updated %s is newer than candidate %s",
				prev.UpdatedAt.UTC().Format(time.RFC3339), db.UpdatedAt.UTC().Format(time.RFC3339))
		}
	}
	raw, err := json.Marshal(db)
	if err != nil {
		return err
	}
	return writeAtomicWithSHA256(path, ".apple-vulndb-*.tmp", raw)
}

func writeAtomicFile(dir, pattern, dest string, data []byte) error {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeAtomicWithSHA256(path, pattern string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if err := writeAtomicFile(dir, pattern, path, raw); err != nil {
		return err
	}
	sidecar := []byte(digest + "  " + filepath.Base(path) + "\n")
	return writeAtomicFile(dir, pattern+".sha256", path+".sha256", sidecar)
}

func httpGetBoundedJSON(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "LASA-VulnDB-Updater/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("response from %s exceeds %d-byte limit", targetURL, maxBytes)
	}
	return raw, nil
}

// UpdateWindowsDB downloads recent official MSRC CVRF v3.0 release documents
// (or a single direct MSRC CSAF/CVRF JSON URL), parses and deduplicates them
// into a local offline WindowsAdvisoryDB, and persists it atomically with a
// SHA-256 sidecar. Only invoked explicitly by `lasa db update --platform windows`.
func UpdateWindowsDB(ctx context.Context, opts WindowsFetchOptions) (*WindowsAdvisoryDB, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = MSRCBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || !isAllowedFeedURL(u) {
		return nil, fmt.Errorf("windows vulnerability feed URL must use HTTPS: %q", baseURL)
	}
	client := opts.Client
	if client == nil {
		client = defaultSecureHTTPClient()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	maxRel := opts.MaxReleases
	if maxRel <= 0 {
		maxRel = defaultMSRCMaxReleases
	}
	if maxRel > maxMSRCMaxReleases {
		maxRel = maxMSRCMaxReleases
	}
	trustModel := "https_transport"
	if u.Scheme != "https" {
		trustModel = "local_integrity"
	}

	// If the caller supplied a direct .json document URL, parse it directly.
	if strings.HasSuffix(strings.ToLower(u.Path), ".json") {
		raw, gerr := httpGetBoundedJSON(ctx, client, baseURL, MaxMSRCAdvisoryBytes)
		if gerr != nil {
			return nil, fmt.Errorf("fetch MSRC document: %w", gerr)
		}
		parsed, perr := ParseMSRCAdvisories(raw)
		if perr != nil {
			return nil, perr
		}
		parsed.TrustModel = trustModel
		if parsed.UpdatedAt.IsZero() {
			parsed.UpdatedAt = now
		}
		dest := opts.DestPath
		if dest == "" {
			dest = WindowsDefaultDBPath()
		}
		if err := SaveWindowsAdvisoryDBAtomic(dest, &parsed, opts.AllowRollback); err != nil {
			return nil, err
		}
		return &parsed, nil
	}

	// Standard MSRC CVRF v3.0 flow: GET /updates -> sort newest -> GET /cvrf/{id}.
	indexURL := baseURL + "/updates"
	indexRaw, err := httpGetBoundedJSON(ctx, client, indexURL, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("fetch MSRC updates index: %w", err)
	}
	var indexDoc struct {
		Value []struct {
			ID                 string `json:"ID"`
			CurrentReleaseDate string `json:"CurrentReleaseDate"`
		} `json:"value"`
	}
	if err := json.Unmarshal(indexRaw, &indexDoc); err != nil {
		return nil, fmt.Errorf("decode MSRC updates index: %w", err)
	}
	if len(indexDoc.Value) == 0 {
		return nil, fmt.Errorf("MSRC updates index returned zero releases")
	}

	type relEntry struct {
		id string
		ts time.Time
	}
	var rels []relEntry
	for _, v := range indexDoc.Value {
		id := strings.TrimSpace(v.ID)
		if id == "" {
			continue
		}
		ts, _ := parseCVRFTime(v.CurrentReleaseDate)
		rels = append(rels, relEntry{id: id, ts: ts})
	}
	sort.Slice(rels, func(i, j int) bool {
		if !rels[i].ts.Equal(rels[j].ts) {
			return rels[i].ts.After(rels[j].ts)
		}
		return rels[i].id > rels[j].id
	})
	if len(rels) > maxRel {
		rels = rels[:maxRel]
	}

	merged := WindowsAdvisoryDB{
		SchemaVersion:  WindowsMSRCSchemaVersion,
		Source:         "msrc-cvrf-v3:" + baseURL,
		TrustModel:     trustModel,
		UpdatedAt:      now,
		KBSupersedence: map[string][]string{},
	}
	seen := map[string]struct{}{}
	fetchedAny := false

	for _, rel := range rels {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		cvrfURL := fmt.Sprintf("%s/cvrf/%s", baseURL, url.PathEscape(rel.id))
		raw, gerr := httpGetBoundedJSON(ctx, client, cvrfURL, MaxMSRCAdvisoryBytes)
		if gerr != nil {
			if !opts.AllowPartial {
				return nil, fmt.Errorf("fetch MSRC CVRF %s: %w", rel.id, gerr)
			}
			merged.InvalidRecords++
			continue
		}
		sub, perr := ParseMSRCAdvisories(raw)
		if perr != nil {
			if !opts.AllowPartial {
				return nil, fmt.Errorf("parse MSRC CVRF %s: %w", rel.id, perr)
			}
			merged.InvalidRecords++
			continue
		}
		fetchedAny = true
		merged.InvalidRecords += sub.InvalidRecords
		for kb, targets := range sub.KBSupersedence {
			mergeKBSupersedence(merged.KBSupersedence, kb, targets)
		}
		for _, adv := range sub.Advisories {
			k := adv.ID + "|" + adv.Product + "|" + adv.Arch + "|" + adv.FixedBuild + "|" + strings.Join(adv.FixedKBs, ",")
			if _, dup := seen[k]; dup {
				continue
			}
			if len(merged.Advisories) >= MaxMSRCAdvisoryEntries {
				break
			}
			seen[k] = struct{}{}
			merged.Advisories = append(merged.Advisories, adv)
		}
	}
	if !fetchedAny || len(merged.Advisories) == 0 {
		return nil, fmt.Errorf("no usable MSRC advisories fetched from %s", baseURL)
	}

	dest := opts.DestPath
	if dest == "" {
		dest = WindowsDefaultDBPath()
	}
	if err := SaveWindowsAdvisoryDBAtomic(dest, &merged, opts.AllowRollback); err != nil {
		return nil, err
	}
	return &merged, nil
}

// UpdateAppleDB downloads Apple's public macOS release metadata feed (GDMF v2
// PMV) or a structured Apple advisory JSON feed, parses it into a normalized
// AppleAdvisoryDB, and saves it atomically with a SHA-256 sidecar.
func UpdateAppleDB(ctx context.Context, opts AppleFetchOptions) (*AppleAdvisoryDB, error) {
	feedURL := strings.TrimSpace(opts.FeedURL)
	if feedURL == "" {
		feedURL = AppleGDMFURL
	}
	u, err := url.Parse(feedURL)
	if err != nil || !isAllowedFeedURL(u) {
		return nil, fmt.Errorf("apple vulnerability feed URL must use HTTPS: %q", feedURL)
	}
	client := opts.Client
	if client == nil {
		client = defaultSecureHTTPClient()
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

	raw, err := httpGetBoundedJSON(ctx, client, feedURL, MaxAppleAdvisoryBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch Apple advisory feed: %w", err)
	}

	// Try structured Apple advisory JSON first; if not present, parse Apple GDMF v2 PMV.
	db, perr := ParseAppleAdvisories(raw)
	if perr != nil {
		gdmfDB, gerr := parseAppleGDMFv2(raw, feedURL, now)
		if gerr != nil {
			return nil, fmt.Errorf("parse Apple feed (neither structured advisories nor GDMF v2 PMV): %w", gerr)
		}
		db = gdmfDB
	}
	db.TrustModel = trustModel
	if db.UpdatedAt.IsZero() {
		db.UpdatedAt = now
	}

	dest := opts.DestPath
	if dest == "" {
		dest = AppleDefaultDBPath()
	}
	if err := SaveAppleAdvisoryDBAtomic(dest, &db, opts.AllowRollback); err != nil {
		return nil, err
	}
	return &db, nil
}

// parseAppleGDMFv2 decodes Apple's official https://gdmf.apple.com/v2/pmv
// public macOS release metadata feed into supported-train lifecycles and
// minimum-current security release advisories per active macOS train.
func parseAppleGDMFv2(raw []byte, sourceURL string, now time.Time) (AppleAdvisoryDB, error) {
	type gdmfEntry struct {
		ProductVersion string `json:"ProductVersion"`
		PostingDate    string `json:"PostingDate"`
		ExpirationDate string `json:"ExpirationDate"`
	}
	var doc struct {
		PublicAssetSets struct {
			MacOS []gdmfEntry `json:"macOS"`
		} `json:"PublicAssetSets"`
		AssetSets struct {
			MacOS []gdmfEntry `json:"macOS"`
		} `json:"AssetSets"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return AppleAdvisoryDB{}, err
	}
	entries := doc.PublicAssetSets.MacOS
	if len(entries) == 0 {
		entries = doc.AssetSets.MacOS
	}
	if len(entries) == 0 {
		return AppleAdvisoryDB{}, fmt.Errorf("GDMF payload contains no macOS asset entries")
	}

	// Track the highest posted ProductVersion per major macOS train.
	latestByTrain := map[string]MacOSVersion{}
	postingByTrain := map[string]string{}
	for _, e := range entries {
		ver, err := ParseMacOSVersion(e.ProductVersion, "", "", "")
		if err != nil || ver.Major <= 0 {
			continue
		}
		train := fmt.Sprintf("%d", ver.Major)
		prev, exists := latestByTrain[train]
		if !exists || CompareMacOSVersion(ver, prev) > 0 {
			latestByTrain[train] = ver
			postingByTrain[train] = strings.TrimSpace(e.PostingDate)
		}
	}
	if len(latestByTrain) == 0 {
		return AppleAdvisoryDB{}, fmt.Errorf("GDMF macOS entries contained no parseable versions")
	}

	trains := make([]string, 0, len(latestByTrain))
	for tr := range latestByTrain {
		trains = append(trains, tr)
	}
	sort.Strings(trains)

	db := AppleAdvisoryDB{
		SchemaVersion:   AppleAdvisorySchemaVersion,
		Source:          "apple-gdmf-pmv:" + sourceURL,
		UpdatedAt:       now,
		SupportedTrains: trains,
	}
	for _, tr := range trains {
		v := latestByTrain[tr]
		verStr := v.String()
		db.TrainLifecycles = append(db.TrainLifecycles, AppleTrainLifecycle{
			Train: tr,
			EOL:   false,
		})
		summary := fmt.Sprintf("macOS %s security release available (Apple GDMF latest %s)", tr, verStr)
		if pd := postingByTrain[tr]; pd != "" {
			summary += " posted " + pd
		}
		db.Advisories = append(db.Advisories, AppleAdvisory{
			ID:             fmt.Sprintf("APPLE-MACOS-%s-LATEST", tr),
			Product:        "macOS",
			Train:          tr,
			FixedVersion:   verStr,
			Severity:       "high",
			Summary:        summary,
			AdvisorySource: db.Source,
			References:     []string{"https://support.apple.com/en-us/100100"},
		})
	}
	return db, nil
}
