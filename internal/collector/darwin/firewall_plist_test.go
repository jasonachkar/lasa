package darwin

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func TestAbsentFirewallPlistIsUnsupportedNotPassed(t *testing.T) {
	snap := runAllCollectors(context.Background(), darwinplat.NewMemoryHost(), "h")
	for _, o := range snap.Observations {
		if o.Key != "macos.firewall.alf.enabled" {
			continue
		}
		if o.State != domain.Unknown || o.ReasonCode != domain.ReasonUnsupportedPlatform {
			t.Fatalf("state=%s reason=%s", o.State, o.ReasonCode)
		}
		return
	}
	t.Fatal("firewall observation missing")
}
