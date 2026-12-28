package deviceprovider

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func FuzzOpenWrtImport(f *testing.F) {
	f.Add("config wifi-iface\n\toption encryption 'sae'\n")
	f.Add("option key 'secret'\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "uci")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = OpenWrtImport{}.Collect(context.Background(), Target{
			AssetID: "ap-1", Class: netsec.AssetWirelessAP, Scope: "lab", ImportPath: path, Authorized: true,
		})
	})
}

func FuzzStructuredImport(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.device.config/v1","asset_id":"fw-1","settings":{"dev.guest.isolated":true}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			return
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "cfg.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = StructuredImport{}.Collect(context.Background(), Target{
			AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", ImportPath: path, Authorized: true,
		})
	})
}
