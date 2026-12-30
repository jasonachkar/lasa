package discovery

import (
	"encoding/binary"
	"testing"
)

func TestWindowsIPv4FallbackSkipsInvalidAndUnresolvedRows(t *testing.T) {
	row := func(last byte, macLen, kind uint32) []byte {
		b := make([]byte, 24)
		binary.LittleEndian.PutUint32(b[0:4], 7)
		binary.LittleEndian.PutUint32(b[4:8], macLen)
		copy(b[8:], []byte{0x00, 0x11, 0x22, 0x33, 0x44, last})
		copy(b[16:], []byte{192, 0, 2, last})
		binary.LittleEndian.PutUint32(b[20:24], kind)
		return b
	}
	table := binary.LittleEndian.AppendUint32(nil, 4)
	table = append(table, row(1, 6, 3)...)
	table = append(table, row(2, 6, 2)...)
	table = append(table, row(3, 0, 3)...)
	zeroMAC := make([]byte, 24)
	binary.LittleEndian.PutUint32(zeroMAC[0:4], 7)
	binary.LittleEndian.PutUint32(zeroMAC[4:8], 6)
	copy(zeroMAC[16:], []byte{192, 0, 2, 4})
	binary.LittleEndian.PutUint32(zeroMAC[20:24], 3)
	table = append(table, zeroMAC...)
	got, err := parseWindowsIPNetTable(table)
	if err != nil || len(got) != 1 || got[0].Address != "192.0.2.1" {
		t.Fatalf("%v %+v", err, got)
	}
	huge := binary.LittleEndian.AppendUint32(nil, maxWindowsMIBEntries+1)
	if _, err := parseWindowsIPNetTable(huge); err == nil {
		t.Fatal("expected oversized MIB_IPNETTABLE count to be rejected")
	}
}

func TestWindowsVirtualSwitchIsNoted(t *testing.T) {
	notes := interfaceKindNotes([]Interface{{Name: "vEthernet (Default Switch)"}})
	if len(notes) != 1 {
		t.Fatalf("%v", notes)
	}
}
