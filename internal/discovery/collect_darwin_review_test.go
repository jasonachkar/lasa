//go:build darwin

package discovery

import (
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestDarwinUnansweredARPEntryIsNotADevice(t *testing.T) {
	entry := func(last byte, mac []byte) route.Message {
		addrs := make([]route.Addr, unix.RTAX_GATEWAY+1)
		addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: [4]byte{192, 0, 2, last}}
		addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Name: "en0", Addr: mac}
		return &route.RouteMessage{Addrs: addrs}
	}
	got := darwinNeighbors([]route.Message{entry(1, []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55}), entry(2, nil)})
	if len(got) != 1 || got[0].Address != "192.0.2.1" {
		t.Fatalf("%+v", got)
	}
}
