package vuln

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/storage"
)

const (
	// CISAKEVURL is CISA's Known Exploited Vulnerabilities feed.
	CISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// EPSSURL is FIRST's daily Exploit Prediction Scoring System export.
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

	// The scanner reads kev.json and epss.json with this same bound.
	maxIntelFileBytes = 16 << 20
)

// IntelFetchOptions configures an explicit `lasa db update --threat-intel`.
// Ordinary scans never call this.
type IntelFetchOptions struct {
	DestDir  string
	KEVURL   string
	EPSSURL  string
	MaxBytes int64
}

// IntelResult reports what one update stored.
type IntelResult struct {
	KEVCount  int       `json:"kev_count"`
	EPSSCount int       `json:"epss_count"`
	KEVDate   time.Time `json:"kev_date,omitzero"`
	EPSSDate  time.Time `json:"epss_date,omitzero"`
}

// UpdateThreatIntel downloads KEV and EPSS over HTTPS and replaces the local
// files only after both parse, so a bad feed leaves the previous data in place.
func UpdateThreatIntel(ctx context.Context, opts IntelFetchOptions) (IntelResult, error) {
	var out IntelResult
	if opts.KEVURL == "" {
		opts.KEVURL = CISAKEVURL
	}
	if opts.EPSSURL == "" {
		opts.EPSSURL = EPSSURL
	}
	if opts.MaxBytes <= 0 || opts.MaxBytes > maxZipDownload {
		opts.MaxBytes = maxIntelFileBytes
	}
	if opts.DestDir == "" {
		opts.DestDir = filepath.Dir(DefaultDBPath())
	}
	for _, raw := range []string{opts.KEVURL, opts.EPSSURL} {
		if u, err := url.Parse(raw); err != nil || !isAllowedFeedURL(u) {
			return out, fmt.Errorf("threat intelligence feed URL must use HTTPS: %q", raw)
		}
	}
	client := defaultSecureHTTPClient()

	kevRaw, err := httpGetBoundedJSON(ctx, client, opts.KEVURL, opts.MaxBytes)
	if err != nil {
		return out, fmt.Errorf("fetch KEV: %w", err)
	}
	var kev struct {
		DateReleased    time.Time `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(kevRaw, &kev); err != nil {
		return out, fmt.Errorf("parse KEV: %w", err)
	}
	cves := make([]string, 0, len(kev.Vulnerabilities))
	for _, v := range kev.Vulnerabilities {
		if v.CVEID != "" {
			cves = append(cves, v.CVEID)
		}
	}
	if len(cves) == 0 {
		return out, fmt.Errorf("KEV feed lists no vulnerabilities")
	}

	packed, err := httpGetBoundedJSON(ctx, client, opts.EPSSURL, opts.MaxBytes)
	if err != nil {
		return out, fmt.Errorf("fetch EPSS: %w", err)
	}
	scores, scored, err := parseEPSS(packed, opts.MaxBytes)
	if err != nil {
		return out, fmt.Errorf("parse EPSS: %w", err)
	}

	kevFile, err := json.Marshal(map[string]any{"updated_at": kev.DateReleased, "cves": cves})
	if err != nil {
		return out, err
	}
	epssFile, err := json.Marshal(map[string]any{"updated_at": scored, "scores": scores})
	if err != nil {
		return out, err
	}
	if len(epssFile) > maxIntelFileBytes || len(kevFile) > maxIntelFileBytes {
		return out, fmt.Errorf("threat intelligence exceeds the %d-byte local file limit", maxIntelFileBytes)
	}
	if err := storage.AtomicWithParents(filepath.Join(opts.DestDir, "kev.json"), kevFile); err != nil {
		return out, err
	}
	if err := storage.AtomicWithParents(filepath.Join(opts.DestDir, "epss.json"), epssFile); err != nil {
		return out, err
	}
	return IntelResult{KEVCount: len(cves), EPSSCount: len(scores), KEVDate: kev.DateReleased, EPSSDate: scored}, nil
}

func parseEPSS(packed []byte, maxBytes int64) (map[string]float64, time.Time, error) {
	var scored time.Time
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, scored, err
	}
	defer zr.Close()
	// The CSV is several times its compressed size; bound the expansion too.
	limited := &io.LimitedReader{R: zr, N: maxBytes*4 + 1}
	scan := bufio.NewScanner(limited)
	scores := map[string]float64{}
	header := false
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		switch {
		case line == "":
		case strings.HasPrefix(line, "#"):
			if _, value, ok := strings.Cut(line, "score_date:"); ok {
				value, _, _ = strings.Cut(value, ",")
				for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339, "2006-01-02"} {
					if at, perr := time.Parse(layout, value); perr == nil {
						scored = at.UTC()
						break
					}
				}
			}
		case !header:
			if !strings.HasPrefix(line, "cve,epss") {
				return nil, scored, fmt.Errorf("unexpected header %q", line)
			}
			header = true
		default:
			fields := strings.Split(line, ",")
			if len(fields) < 2 {
				return nil, scored, fmt.Errorf("malformed row")
			}
			score, perr := strconv.ParseFloat(fields[1], 64)
			if perr != nil || !(score >= 0 && score <= 1) {
				return nil, scored, fmt.Errorf("score outside 0..1 for %q", fields[0])
			}
			scores[strings.ToUpper(fields[0])] = score
		}
	}
	if err := scan.Err(); err != nil {
		return nil, scored, err
	}
	if limited.N == 0 {
		return nil, scored, fmt.Errorf("expanded feed exceeds limit")
	}
	if len(scores) == 0 {
		return nil, scored, fmt.Errorf("no scores")
	}
	return scores, scored, nil
}
