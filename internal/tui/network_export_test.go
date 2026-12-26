package tui

import (
	"bytes"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestRenderNetworkViewNeverLeaksSecrets(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "tui99zz"
	out := RenderNetworkView([]string{"requirepass " + secret, "api_key=" + secret}, netsec.ExportOptions{Interactive: true})
	if bytes.Contains(out, []byte(secret)) {
		t.Fatalf("interactive TUI leaked credential canary: %s", out)
	}
}
