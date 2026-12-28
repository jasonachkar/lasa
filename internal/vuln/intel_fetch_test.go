package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func intelFeed(t *testing.T, kev, epss string) *httptest.Server {
	t.Helper()
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte(epss))
	_ = zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".gz") {
			_, _ = w.Write(packed.Bytes())
			return
		}
		_, _ = w.Write([]byte(kev))
	}))
	t.Cleanup(srv.Close)
	return srv
}

const testKEV = `{"dateReleased":"2026-12-26T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`
const testEPSS = "#model_version:v2025.03.14,score_date:2026-12-27T00:00:00+0000\ncve,epss,percentile\nCVE-2026-0001,0.97000,0.999\nCVE-2026-0002,0.00043,0.100\n"

func TestUpdateThreatIntelWritesCatalogTheScannerReads(t *testing.T) {
	srv := intelFeed(t, testKEV, testEPSS)
	dir := filepath.Join(t.TempDir(), "db")
	got, err := UpdateThreatIntel(context.Background(), IntelFetchOptions{DestDir: dir, KEVURL: srv.URL + "/kev.json", EPSSURL: srv.URL + "/epss.csv.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if got.KEVCount != 1 || got.EPSSCount != 2 {
		t.Fatalf("counts = %+v", got)
	}
	cat := LoadThreatIntelCatalog(filepath.Join(dir, "vuln.json"))
	if cat == nil || !cat.KEV["CVE-2026-0001"] || cat.EPSS["CVE-2026-0002"] != 0.00043 {
		t.Fatalf("catalog = %+v", cat)
	}
	if want := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC); !cat.EPSSUpdatedAt.Equal(want) {
		t.Fatalf("EPSS source time = %v", cat.EPSSUpdatedAt)
	}
}

func TestUpdateThreatIntelKeepsPreviousCatalogOnBadFeed(t *testing.T) {
	good := intelFeed(t, testKEV, testEPSS)
	dir := filepath.Join(t.TempDir(), "db")
	opts := IntelFetchOptions{DestDir: dir, KEVURL: good.URL + "/kev.json", EPSSURL: good.URL + "/epss.csv.gz"}
	if _, err := UpdateThreatIntel(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]*httptest.Server{
		"empty kev":    intelFeed(t, `{"vulnerabilities":[]}`, testEPSS),
		"not json":     intelFeed(t, `<html>`, testEPSS),
		"bad score":    intelFeed(t, testKEV, "cve,epss\nCVE-2026-0001,7\n"),
		"wrong header": intelFeed(t, testKEV, "a,b\nx,y\n"),
	} {
		opts.KEVURL, opts.EPSSURL = bad.URL+"/kev.json", bad.URL+"/epss.csv.gz"
		if _, err := UpdateThreatIntel(context.Background(), opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if cat := LoadThreatIntelCatalog(filepath.Join(dir, "vuln.json")); cat == nil || len(cat.EPSS) != 2 {
		t.Fatalf("previous catalog lost: %+v", cat)
	}
}

func TestUpdateThreatIntelRefusesPlainHTTPAndOversizedFeeds(t *testing.T) {
	if _, err := UpdateThreatIntel(context.Background(), IntelFetchOptions{DestDir: t.TempDir(), KEVURL: "http://example.com/kev.json"}); err == nil {
		t.Fatal("plain HTTP accepted")
	}
	srv := intelFeed(t, testKEV, testEPSS)
	_, err := UpdateThreatIntel(context.Background(), IntelFetchOptions{DestDir: t.TempDir(), KEVURL: srv.URL + "/kev.json", EPSSURL: srv.URL + "/epss.csv.gz", MaxBytes: 16})
	if err == nil {
		t.Fatal("oversized feed accepted")
	}
}
