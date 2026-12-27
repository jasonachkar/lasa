package deviceprovider

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
)

func importFixture(t *testing.T, p Provider, class netsec.AssetClass, content string) (Result, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p.Collect(t.Context(), Target{Authorized: true, AssetID: "device", Class: class, Scope: "lab", ImportPath: path})
}

func TestStructuredImportRejectsUnboundAndMalformedSettings(t *testing.T) {
	const good = `{"schema":"lasa.device.config/v1","asset_id":"device","settings":{"dev.fw.default_deny_inbound":true,"dev.fw.any_to_any_allow_count":2}}`
	res, err := importFixture(t, StructuredImport{}, netsec.AssetFirewall, good)
	if err != nil || len(res.Evidence) != 2 || res.Evidence[0].Count == nil || *res.Evidence[0].Count != 2 || res.Evidence[1].Boolean == nil || !*res.Evidence[1].Boolean {
		t.Errorf("typed results missing: %+v %v", res, err)
	}
	for _, record := range res.Evidence {
		if record.Verification == domain.Verified || record.Integrity == domain.Verified || record.Source != domain.SourceOffline {
			t.Fatal("unsigned observation was authenticated")
		}
	}
	for _, bad := range []string{
		`{"schema":"lasa.device.config/v1","settings":{"dev.fw.default_deny_inbound":true}}`,
		`{"schema":"lasa.device.config/v1","asset_id":"device","settings":{"dev.guest.isolated":true}}`,
		`{"schema":"lasa.device.config/v1","asset_id":"device","settings":{"dev.fw.default_deny_inbound":null}}`,
		`{"schema":"lasa.device.config/v1","asset_id":"device","settings":{"dev.fw.default_deny_inbound":false,"dev.fw.default_deny_inbound":true}}`,
		`{"schema":"lasa.device.config/v1","asset_id":"device","settings":{"dev.fw.any_to_any_allow_count":-1}}`,
		`{"schema":"lasa.device.config/v1","asset_id":"device","settings":{},"unrecognized":true}`,
		`{"schema":"lasa.device.config/v1","asset_id":"device","settings":{"dev.unknown":true}}`,
	} {
		if _, err = importFixture(t, StructuredImport{}, netsec.AssetFirewall, bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestUCIWirelessRequiresAllApplicableSections(t *testing.T) {
	const wifi = "config wifi-iface\n option mode 'ap'\n option encryption "
	for _, tc := range []struct {
		data string
		want string
	}{
		{wifi + "'sae'\n" + wifi + "'none'", "weak"},
		{wifi + "'sae'\n" + wifi + "'psk2'", "weak"},
		{wifi + "'sae'\n" + wifi + "'wpa2+ccmp'", "strong"},
		{wifi + "'none'\n option disabled '1'\n" + wifi + "'sae'", "strong"},
		{wifi + "'sae'\n" + wifi + "'ORCHID-CANARY-04572'", "unknown"},
		{wifi + "'sae'\n option encryption 'none'", "unknown"},
		{"config defaults\n option encryption 'none'", "unknown"},
		{"config wifi-iface\n option mode 'sta'\n option encryption 'sae'", "unknown"},
		{"config wifi-iface\n option encryption 'ORCHID-CANARY-04572'", "unknown"},
		{"config dropbear\n option enable '1'\nconfig wifi-iface\n option isolate '1'", "unknown"},
	} {
		res, err := importFixture(t, OpenWrtImport{}, netsec.AssetWirelessAP, tc.data)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), "ORCHID-CANARY") {
			t.Error("unrecognized encryption text left importer")
		}
		got := "unknown"
		for _, r := range res.Evidence {
			if r.Key != "dev.wifi.strong_security" || r.Boolean == nil || r.Source != domain.SourceOffline || r.Verification != domain.Unverified {
				t.Errorf("unexpected observation %q", r.Key)
				continue
			}
			if *r.Boolean {
				got = "strong"
			} else {
				got = "weak"
			}
		}
		if got != tc.want {
			t.Errorf("got %s want %s for %q", got, tc.want, tc.data)
		}
	}
}

func TestLocalAgentPreservesCollectionIdentityAndTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	snap := domain.Snapshot{Schema: domain.SchemaVersion, ScanID: "scan", Completed: now.Add(-5 * 24 * time.Hour), Host: domain.Host{ID: "device", OS: "linux", Architecture: "amd64"}}
	domain.EmptyCollections(&snap)
	run := func(class netsec.AssetClass) (Result, error) {
		t.Helper()
		data, err := report.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		return importFixture(t, LASAAgent{}, class, string(data))
	}
	got, err := run(netsec.AssetLinuxServer)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CollectedAt.Equal(snap.Completed) || len(got.Evidence) == 0 || got.Evidence[0].Current(now, 72*time.Hour) || got.Evidence[0].Source != domain.SourceOffline {
		t.Error("unsigned stale host report presented as a fresh enrolled measurement")
	}
	if _, err = run(netsec.AssetWindowsServer); err == nil {
		t.Error("accepted incompatible platform")
	}
	snap.Host.ID = "unrelated"
	if _, err = run(netsec.AssetLinuxServer); err == nil {
		t.Error("accepted unrelated report")
	}
}
