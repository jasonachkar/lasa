//go:build linux

package discovery

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxIPv6NeighborFrame(t *testing.T) {
	// ndmsg is followed by aligned length/type/value rtattr records.
	data := make([]byte, unix.SizeofNdMsg+20+12)
	data[0] = unix.AF_INET6
	binary.NativeEndian.PutUint32(data[4:8], 3)
	binary.NativeEndian.PutUint16(data[8:10], unix.NUD_REACHABLE)
	attr := data[unix.SizeofNdMsg:]
	binary.NativeEndian.PutUint16(attr[:2], 20)
	binary.NativeEndian.PutUint16(attr[2:4], unix.NDA_DST)
	copy(attr[4:], net.ParseIP("fe80::7").To16())
	binary.NativeEndian.PutUint16(attr[20:22], 10)
	binary.NativeEndian.PutUint16(attr[22:24], unix.NDA_LLADDR)
	copy(attr[24:], []byte{2, 3, 4, 5, 6, 7})
	msg := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH}, Data: data}
	got, ok := parseLinuxNeighbor(msg, []Interface{{Index: 3, Name: "eth0"}})
	if !ok || got.Address != "fe80::7" || got.MAC != "02:03:04:05:06:07" || got.Interface != "eth0" {
		t.Error("lost a valid cached IPv6 neighbor")
	}
	for _, bad := range []uint16{unix.NUD_FAILED, unix.NUD_INCOMPLETE} {
		binary.NativeEndian.PutUint16(data[8:10], bad)
		if _, ok := parseLinuxNeighbor(msg, nil); ok {
			t.Error("unresolved MAC passed as a device")
		}
	}
	binary.NativeEndian.PutUint16(data[8:10], unix.NUD_STALE)
	binary.NativeEndian.PutUint16(attr[:2], 65535)
	if _, ok := parseLinuxNeighbor(msg, nil); ok {
		t.Error("accepted oversized attribute")
	}
}

func TestDistinctLinuxNeighborIdentitiesSurviveForConflictHandling(t *testing.T) {
	a := Neighbor{Interface: "a", Address: "192.0.2.1", MAC: "02:01:02:03:04:05"}
	b := a
	b.MAC = "02:01:02:03:04:06"
	if len(mergeNeighbors([]Neighbor{a}, []Neighbor{a, b})) != 2 {
		t.Error("silently chose between conflicting neighbors")
	}
}
