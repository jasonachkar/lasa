//go:build windows

package discovery

import (
	"context"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsMIBLayoutsMatchParsers(t *testing.T) {
	if unsafe.Sizeof(mibIPNetRow2{}) != windowsIPNetRowSize {
		t.Fatalf("neighbor row size %d, parser expects %d", unsafe.Sizeof(mibIPNetRow2{}), windowsIPNetRowSize)
	}
	if unsafe.Offsetof(mibIPNetTable2{}.Table) != windowsIPNetTableHeader {
		t.Fatalf("neighbor table header %d, parser expects %d", unsafe.Offsetof(mibIPNetTable2{}.Table), windowsIPNetTableHeader)
	}
	if unsafe.Sizeof(windows.MibIpForwardRow2{}) != windowsIPForwardRowSize {
		t.Fatalf("route row size %d, parser expects %d", unsafe.Sizeof(windows.MibIpForwardRow2{}), windowsIPForwardRowSize)
	}
	if unsafe.Offsetof(windows.MibIpForwardTable2{}.Table) != windowsIPForwardTableHeader {
		t.Fatalf("route table header %d, parser expects %d", unsafe.Offsetof(windows.MibIpForwardTable2{}.Table), windowsIPForwardTableHeader)
	}
}

func TestWindowsCollectReadsLocalIPv4AndIPv6TablesWithoutProbes(t *testing.T) {
	snap, err := Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Interfaces) == 0 {
		t.Fatal("expected local Windows interfaces")
	}
	if _, err := dumpWindowsNeighbors(); err != nil {
		t.Fatalf("neighbor table: %v", err)
	}
	if _, err := dumpWindowsRoutes(); err != nil {
		t.Fatalf("routing table: %v", err)
	}
}
