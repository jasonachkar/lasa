package vuln

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type xpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f xpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mockHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestUpdateWindowsDBFromMockMSRCCVRF(t *testing.T) {
	cvrfDec := `{
		"DocumentTracking":{"Identification":{"ID":{"Value":"2026-Dec"}},"CurrentReleaseDate":"2026-12-08T08:00:00Z"},
		"ProductTree":{"FullProductName":[{"ProductID":"12242","Value":"Windows 11 Version 23H2 for x64-based Systems"}]},
		"Vulnerability":[{
			"CVE":"CVE-2026-50001",
			"Title":{"Value":"Windows Kernel EoP"},
			"Threats":[{"Type":3,"Description":{"Value":"Critical"},"ProductID":["12242"]}],
			"Remediations":[{"Type":2,"Description":{"Value":"5048685"},"FixedBuild":"10.0.22631.4602","ProductID":["12242"]}]
		}]
	}`
	cvrfNov := `{
		"DocumentTracking":{"Identification":{"ID":{"Value":"2026-Nov"}},"CurrentReleaseDate":"2026-11-10T08:00:00Z"},
		"ProductTree":{"FullProductName":[{"ProductID":"12242","Value":"Windows 11 Version 23H2 for x64-based Systems"}]},
		"Vulnerability":[{
			"CVE":"CVE-2026-49001",
			"Title":{"Value":"Windows Win32k EoP"},
			"Threats":[{"Type":3,"Description":{"Value":"Important"},"ProductID":["12242"]}],
			"Remediations":[{"Type":2,"Description":{"Value":"5046633"},"FixedBuild":"10.0.22631.4460","ProductID":["12242"]}]
		}]
	}`
	client := &http.Client{Transport: xpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/updates":
			return mockHTTPResponse(http.StatusOK, `{"value":[
				{"ID":"","CurrentReleaseDate":"2026-10-01T00:00:00Z"},
				{"ID":"2026-Nov","CurrentReleaseDate":"2026-11-10T08:00:00Z"},
				{"ID":"2026-Dec","CurrentReleaseDate":"2026-12-08T08:00:00Z"},
				{"ID":"2026-Dec-Dup","CurrentReleaseDate":"2026-12-08T08:00:00Z"}
			]}`), nil
		case "/cvrf/2026-Dec":
			return mockHTTPResponse(http.StatusOK, cvrfDec), nil
		case "/cvrf/2026-Dec-Dup":
			return mockHTTPResponse(http.StatusOK, cvrfDec), nil
		case "/cvrf/2026-Nov":
			return mockHTTPResponse(http.StatusOK, cvrfNov), nil
		case "/direct.json":
			return mockHTTPResponse(http.StatusOK, cvrfDec), nil
		case "/bad.json":
			return mockHTTPResponse(http.StatusOK, `{invalid`), nil
		case "/500.json":
			return mockHTTPResponse(http.StatusInternalServerError, `err`), nil
		default:
			return mockHTTPResponse(http.StatusNotFound, `not found`), nil
		}
	})}

	dest := filepath.Join(t.TempDir(), "windows-vulndb.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	db, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:     "https://msrc.example.test",
		DestPath:    dest,
		MaxReleases: 3,
		Client:      client,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("UpdateWindowsDB failed: %v", err)
	}
	if len(db.Advisories) != 2 {
		t.Fatalf("expected 2 deduplicated advisories, got %d", len(db.Advisories))
	}
	if db.TrustModel != "https_transport" {
		t.Fatalf("expected https_transport trust model, got %q", db.TrustModel)
	}

	loaded, err := LoadWindowsAdvisoryDB(dest)
	if err != nil {
		t.Fatalf("LoadWindowsAdvisoryDB failed: %v", err)
	}
	rep := MatchWindows(WindowsHostInventory{OSVersion: "10.0.22631.4400", Arch: "amd64", Now: now}, loaded)
	if len(rep.Vulnerabilities) != 2 || rep.Status != domain.ControlFail {
		t.Fatalf("expected 2 matched CVEs on unpatched host, got %d status=%s", len(rep.Vulnerabilities), rep.Status)
	}

	// Rollback protection: older timestamp must be rejected.
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:  "https://msrc.example.test",
		DestPath: dest,
		Client:   client,
		Now:      func() time.Time { return now.Add(-24 * time.Hour) },
	}); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("expected rollback rejection, got %v", err)
	}

	// Direct .json document flow + HTTP loopback trust_model.
	directDest := filepath.Join(t.TempDir(), "direct.json")
	directDB, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:  "http://127.0.0.1/direct.json",
		DestPath: directDest,
		Client:   client,
		Now:      func() time.Time { return now },
	})
	if err != nil || len(directDB.Advisories) != 1 || directDB.TrustModel != "local_integrity" {
		t.Fatalf("direct JSON fetch failed: db=%+v err=%v", directDB, err)
	}

	// Direct .json error branches (HTTP 500, invalid JSON).
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:  "https://msrc.example.test/500.json",
		DestPath: directDest,
		Client:   client,
	}); err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:  "https://msrc.example.test/bad.json",
		DestPath: directDest,
		Client:   client,
	}); err == nil {
		t.Fatal("expected bad JSON error")
	}

	// Non-HTTPS non-loopback URL must be rejected.
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:  "http://example.invalid/cvrf",
		DestPath: dest,
		Client:   client,
	}); err == nil {
		t.Fatal("expected non-HTTPS rejection")
	}

	// AllowPartial vs strict failure when one release fails or is malformed.
	partialClient := &http.Client{Transport: xpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/updates":
			return mockHTTPResponse(http.StatusOK, `{"value":[
				{"ID":"2026-Dec","CurrentReleaseDate":"2026-12-08T08:00:00Z"},
				{"ID":"2026-Bad","CurrentReleaseDate":"2026-11-08T08:00:00Z"},
				{"ID":"2026-Err","CurrentReleaseDate":"2026-10-08T08:00:00Z"}
			]}`), nil
		case "/cvrf/2026-Dec":
			return mockHTTPResponse(http.StatusOK, cvrfDec), nil
		case "/cvrf/2026-Bad":
			return mockHTTPResponse(http.StatusOK, `{not-json`), nil
		default:
			return mockHTTPResponse(http.StatusInternalServerError, `boom`), nil
		}
	})}
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:     "https://msrc.example.test",
		DestPath:    filepath.Join(t.TempDir(), "strict.json"),
		MaxReleases: 99,
		Client:      partialClient,
	}); err == nil {
		t.Fatal("expected strict failure on bad release")
	}
	partialDB, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{
		BaseURL:      "https://msrc.example.test",
		DestPath:     filepath.Join(t.TempDir(), "partial.json"),
		MaxReleases:  3,
		AllowPartial: true,
		Client:       partialClient,
		Now:          func() time.Time { return now },
	})
	if err != nil || len(partialDB.Advisories) != 1 || partialDB.InvalidRecords < 2 {
		t.Fatalf("expected partial DB with 1 advisory and >=2 invalid records, got db=%+v err=%v", partialDB, err)
	}

	// Empty updates index and invalid index JSON.
	emptyClient := &http.Client{Transport: xpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/empty/updates" {
			return mockHTTPResponse(http.StatusOK, `{"value":[]}`), nil
		}
		return mockHTTPResponse(http.StatusOK, `{bad`), nil
	})}
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{BaseURL: "https://msrc.example.test/empty", DestPath: dest, Client: emptyClient}); err == nil {
		t.Fatal("expected zero releases error")
	}
	if _, err := UpdateWindowsDB(context.Background(), WindowsFetchOptions{BaseURL: "https://msrc.example.test/bad", DestPath: dest, Client: emptyClient}); err == nil {
		t.Fatal("expected invalid index JSON error")
	}

	// Nil DB save protection.
	if err := SaveWindowsAdvisoryDBAtomic(dest, nil, false); err == nil {
		t.Fatal("expected nil DB error")
	}
}

func TestUpdateAppleDBFromMockGDMFAndStructured(t *testing.T) {
	client := &http.Client{Transport: xpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/gdmf":
			return mockHTTPResponse(http.StatusOK, `{
				"PublicAssetSets":{
					"macOS":[
						{"ProductVersion":"not-a-version","PostingDate":"2026-11-01"},
						{"ProductVersion":"15.2","PostingDate":"2026-11-15"},
						{"ProductVersion":"15.3.1","PostingDate":"2026-12-10"},
						{"ProductVersion":"14.7.2","PostingDate":"2026-12-10"}
					]
				}
			}`), nil
		case "/assetsets":
			return mockHTTPResponse(http.StatusOK, `{"AssetSets":{"macOS":[{"ProductVersion":"15.3.1","PostingDate":"2026-12-10"}]}}`), nil
		case "/structured":
			return mockHTTPResponse(http.StatusOK, `{"schema_version":"apple-advisories-v1","source":"test","advisories":[{"id":"CVE-2026-70001","product":"macOS","train":"15","fixed_version":"15.3.1","severity":"high"}]}`), nil
		case "/empty":
			return mockHTTPResponse(http.StatusOK, `{"PublicAssetSets":{"macOS":[]}}`), nil
		case "/unparseable":
			return mockHTTPResponse(http.StatusOK, `{"PublicAssetSets":{"macOS":[{"ProductVersion":"bogus"}]}}`), nil
		default:
			return mockHTTPResponse(http.StatusBadGateway, `err`), nil
		}
	})}

	dest := filepath.Join(t.TempDir(), "apple-vulndb.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	db, err := UpdateAppleDB(context.Background(), AppleFetchOptions{
		FeedURL:  "https://gdmf.example.test/gdmf",
		DestPath: dest,
		Client:   client,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("UpdateAppleDB failed: %v", err)
	}
	if len(db.Advisories) != 2 || len(db.SupportedTrains) != 2 {
		t.Fatalf("expected 2 trains & 2 advisories, got %d / %d", len(db.SupportedTrains), len(db.Advisories))
	}

	loaded, err := LoadAppleAdvisoryDB(dest)
	if err != nil {
		t.Fatalf("LoadAppleAdvisoryDB failed: %v", err)
	}
	repOutdated := MatchMacOS(MacOSHostInventory{ProductVersion: "15.1", BuildVersion: "24B83", Arch: "arm64", Now: now}, loaded)
	if len(repOutdated.Vulnerabilities) != 1 || repOutdated.Status != domain.ControlFail {
		t.Fatalf("expected outdated macOS 15.1 to match 15.3.1 update, got vulns=%d status=%s", len(repOutdated.Vulnerabilities), repOutdated.Status)
	}
	repCurrent := MatchMacOS(MacOSHostInventory{ProductVersion: "15.3.1", BuildVersion: "24D70", Arch: "arm64", Now: now}, loaded)
	if len(repCurrent.Vulnerabilities) != 0 || repCurrent.Status != domain.ControlPass {
		t.Fatalf("expected current macOS 15.3.1 to pass, got vulns=%d status=%s", len(repCurrent.Vulnerabilities), repCurrent.Status)
	}

	// Rollback protection on Apple DB.
	if _, err := UpdateAppleDB(context.Background(), AppleFetchOptions{
		FeedURL:  "https://gdmf.example.test/gdmf",
		DestPath: dest,
		Client:   client,
		Now:      func() time.Time { return now.Add(-24 * time.Hour) },
	}); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("expected apple rollback rejection, got %v", err)
	}

	// Structured Apple advisory feed + AssetSets fallback.
	if _, err := UpdateAppleDB(context.Background(), AppleFetchOptions{
		FeedURL:  "http://localhost/structured",
		DestPath: filepath.Join(t.TempDir(), "structured.json"),
		Client:   client,
		Now:      func() time.Time { return now },
	}); err != nil {
		t.Fatalf("structured apple feed failed: %v", err)
	}
	if _, err := UpdateAppleDB(context.Background(), AppleFetchOptions{
		FeedURL:  "https://gdmf.example.test/assetsets",
		DestPath: filepath.Join(t.TempDir(), "assetsets.json"),
		Client:   client,
		Now:      func() time.Time { return now },
	}); err != nil {
		t.Fatalf("assetsets apple feed failed: %v", err)
	}

	// Error cases: empty entries, unparseable versions, HTTP 502, non-HTTPS, nil save.
	for _, path := range []string{"/empty", "/unparseable", "/502"} {
		if _, err := UpdateAppleDB(context.Background(), AppleFetchOptions{
			FeedURL:  "https://gdmf.example.test" + path,
			DestPath: filepath.Join(t.TempDir(), "err.json"),
			Client:   client,
		}); err == nil {
			t.Fatalf("expected error for %s", path)
		}
	}
	if _, err := UpdateAppleDB(context.Background(), AppleFetchOptions{
		FeedURL:  "http://example.invalid/pmv",
		DestPath: dest,
		Client:   client,
	}); err == nil {
		t.Fatal("expected non-HTTPS rejection")
	}
	if err := SaveAppleAdvisoryDBAtomic(dest, nil, false); err == nil {
		t.Fatal("expected nil Apple DB error")
	}
}

func TestCrossPlatformHTTPHelpers(t *testing.T) {
	if isAllowedFeedURL(nil) {
		t.Fatal("nil URL must be rejected")
	}
	c := defaultSecureHTTPClient()
	httpsReq, _ := http.NewRequest(http.MethodGet, "https://example.com/a", nil)
	httpReq, _ := http.NewRequest(http.MethodGet, "http://example.com/a", nil)
	if err := c.CheckRedirect(httpsReq, []*http.Request{httpsReq}); err != nil {
		t.Fatalf("valid HTTPS redirect rejected: %v", err)
	}
	if err := c.CheckRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
		t.Fatal("expected non-HTTPS redirect rejection")
	}
	if err := c.CheckRedirect(httpsReq, make([]*http.Request, 5)); err == nil {
		t.Fatal("expected max redirects rejection")
	}

	// Oversized response guard.
	bigClient := &http.Client{Transport: xpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(make([]byte, 32))),
		}, nil
	})}
	if _, err := httpGetBoundedJSON(context.Background(), bigClient, "https://example.com/big", 16); err == nil {
		t.Fatal("expected oversized response error")
	}
	if u, _ := url.Parse("http://127.0.0.1/test"); !isAllowedFeedURL(u) {
		t.Fatal("loopback HTTP should be allowed for local test harnesses")
	}
}

func TestLoadWindowsAndAppleDBFailClosedOnUnreadableSidecar(t *testing.T) {
	dir := t.TempDir()

	winPath := filepath.Join(dir, "windows-vulndb.json")
	if err := os.WriteFile(winPath, []byte(`{"DocumentTracking":{"Identification":{"ID":{"Value":"2026-Dec"}}},"Vulnerability":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(winPath+".sha256", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWindowsAdvisoryDB(winPath); err == nil {
		t.Fatal("LoadWindowsAdvisoryDB must fail closed when .sha256 sidecar is unreadable")
	}

	applePath := filepath.Join(dir, "apple-vulndb.json")
	if err := os.WriteFile(applePath, []byte(`{"schema_version":"apple-advisories-v1","advisories":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(applePath+".sha256", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAppleAdvisoryDB(applePath); err == nil {
		t.Fatal("LoadAppleAdvisoryDB must fail closed when .sha256 sidecar is unreadable")
	}
}

func FuzzParseAppleAdvisories(f *testing.F) {
	f.Add([]byte(`{"schema_version":"apple-advisories-v1","advisories":[{"id":"CVE-2026-1","product":"macOS","train":"15","fixed_version":"15.3","severity":"high"}]}`))
	f.Add([]byte(`{"PublicAssetSets":{"macOS":[{"ProductVersion":"15.3.1","PostingDate":"2026-12-10"}]}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseAppleAdvisories(data)
		_, _ = parseAppleGDMFv2(data, "fuzz", time.Unix(1760000000, 0).UTC())
	})
}
