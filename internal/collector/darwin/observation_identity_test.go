package darwin

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	platform "github.com/jasonachkar/lasa/internal/platform/darwin"
	"github.com/jasonachkar/lasa/internal/report"
)

func TestSharedEndpointAndSysctlRoundTrip(t *testing.T) {
	h := platform.NewMemoryHost()
	h.SysctlData.IntSysctls = map[string]int64{"net.inet.ip.forwarding": 0}
	socket := platform.SocketEntry{Proto: "udp", LocalAddr: "0.0.0.0", LocalPort: 5353, State: "LISTEN"}
	other := socket
	other.PID = 77
	h.Sockets = []platform.SocketEntry{socket, socket, other}
	s := runAllCollectors(context.Background(), h, "fixture")
	s.Schema = domain.SchemaVersion
	s.ScanID = "shared-endpoint"
	raw, err := report.Render(s, "json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := report.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, o := range got.Observations {
		counts[o.Key]++
	}
	if counts["macos.sysctl.net.inet.ip.forwarding"] != 1 || counts["socket.endpoint"] != 2 {
		t.Fatalf("want one sysctl and two distinct endpoint owners, got %d and %d", counts["macos.sysctl.net.inet.ip.forwarding"], counts["socket.endpoint"])
	}
}

func TestTruncatedSocketTableCannotProveNoListeners(t *testing.T) {
	h := platform.NewMemoryHost()
	h.Sockets = make([]platform.SocketEntry, MaxSockets+1)
	h.Sockets[MaxSockets] = platform.SocketEntry{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 5900, State: "LISTEN"}
	s := runAllCollectors(context.Background(), h, "fixture")
	for _, key := range []string{"macos.firewall.exposed_non_loopback_count", "macos.firewall.sockets.vnc_rdp_exposed_count", "macos.sharing.vnc_not_listening"} {
		found := false
		for _, o := range s.Observations {
			if o.Key != key {
				continue
			}
			found = true
			if o.State != domain.Unknown || o.ReasonCode != domain.ReasonBudgetExhausted {
				t.Errorf("%s got %s (%s)", key, o.State, o.ReasonCode)
			}
		}
		if !found {
			t.Error("missing", key)
		}
	}
}
