package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestNetworkExportCanariesAcrossFormats(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "export99zz"
	env := netsec.Environment{
		Schema: netsec.NetworkReportSchema, Mode: netsec.ModeOfflineCombined, GeneratedAt: time.Now().UTC(),
		Assets: []netsec.Asset{{
			ID: "10.1.2.3", Hostname: "fileserver.lan", Class: netsec.AssetNAS,
			ObservedAddresses: []string{"10.1.2.3"},
			Interfaces:        []netsec.NetworkInterface{{Name: "eth0", MAC: "de:ad:be:ef:00:01", Addresses: []string{"10.1.2.3"}}},
			DeviceEvidence:    map[string]string{"api_key": secret},
		}},
		Connections: []netsec.ConnectionRecord{{ID: "c1", SourceAssetID: "10.1.2.3", DestAssetID: "host-a", Service: "smb"}},
		Segments:    []netsec.NetworkSegment{{ID: "s1", Name: "storage", CIDR: "10.1.2.0/24", Zone: "storage"}},
		SegmentationFindings: []netsec.SegmentationFinding{{
			RuleID: "LASA-XNET-SEG-0001", Severity: "high", Title: "fixture",
			Detail: "asset 10.1.2.3 fileserver.lan de:ad:be:ef:00:01 10.1.2.0/24 api_key=" + secret, AssetIDs: []string{"10.1.2.3"},
		}},
	}
	jsonOut, err := RenderNetworkJSON(env, false, false, NetworkExport{Assets: env.Assets, Connections: env.Connections, Segments: env.Segments})
	if err != nil {
		t.Fatal(err)
	}
	htmlOut, err := RenderNetworkHTML(env, NetworkHTMLOptions{IncludeTopology: false})
	if err != nil {
		t.Fatal(err)
	}
	sarifOut, err := RenderNetworkSARIF(env, false)
	if err != nil {
		t.Fatal(err)
	}
	secureObs, err := RenderSecureObsNetworkJSON(env, false)
	if err != nil {
		t.Fatal(err)
	}
	view := netsec.ExportEnvironment(env, netsec.ExportOptions{})
	terminal := RenderNetworkTerminal([]string{
		fmt.Sprintf("asset %s host %s mac %s range %s", view.Assets[0].ID, view.Assets[0].Hostname, view.Assets[0].Interfaces[0].MAC, view.Segments[0].CIDR),
		"api_key=" + secret,
	}, netsec.ExportOptions{})
	for name, blob := range map[string][]byte{"json": jsonOut, "html": htmlOut, "sarif": sarifOut, "secureobs": secureObs, "terminal": terminal} {
		for _, leak := range []string{secret, "10.1.2.3", "de:ad:be:ef:00:01", "fileserver.lan", "10.1.2.0/24"} {
			if bytes.Contains(blob, []byte(leak)) {
				t.Errorf("%s leaked %q", name, leak)
			}
		}
	}
	detailed, err := RenderNetworkJSON(env, true, false, NetworkExport{Assets: env.Assets, Connections: env.Connections})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(detailed, []byte(secret)) {
		t.Fatal("detailed JSON leaked credential")
	}
	if !bytes.Contains(detailed, []byte("10.1.2.3")) {
		t.Fatal("include-topology JSON omitted authorized address")
	}
}

func TestValidateNetworkFormatRejectsUnknown(t *testing.T) {
	if err := ValidateNetworkFormat("yaml"); err == nil || !strings.Contains(err.Error(), "unsupported format") {
		t.Fatalf("expected explicit format error, got %v", err)
	}
	if err := ValidateNetworkFormat("secureobs"); err != nil {
		t.Fatal(err)
	}
}
