package darwin

import (
	"context"
	"errors"
	"testing"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

var errPermission = errors.New("permission denied")

func TestV4CollectorDarwinFixture(t *testing.T) {
	mh := darwinplat.NewMemoryHost()
	mh.SysctlData = darwinplat.SysctlInfo{
		Machine: "arm64",
		IntSysctls: map[string]int64{
			"kern.sugid_coredump":      0,
			"net.inet.icmp.bmcastecho": 0,
		},
	}
	mh.Files["/Library/Preferences/com.apple.SoftwareUpdate.plist"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>AutomaticCheckEnabled</key><true/></dict></plist>`)
	mh.Stats["/etc/pf.conf"] = darwinplat.FileStat{Path: "/etc/pf.conf", UID: 0, Mode: 0o644}

	b := (V4Collector{Host: mh, HostID: "mac-v4"}).Collect(context.Background())
	if len(b.Observations) != len(controlspec.DarwinV4) {
		t.Fatalf("expected %d observations, got %d", len(controlspec.DarwinV4), len(b.Observations))
	}
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["mac4.sysctl.kern.sugid_coredump"]; o.State != domain.Observed || o.Value != "0" {
		t.Errorf("kern.sugid_coredump got %+v", o)
	}
	if o := byKey["mac4.pl.com_apple_softwareupdate.automaticcheckenabled"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("AutomaticCheckEnabled got %+v", o)
	}
	if o := byKey["mac4.fmode.etc_pf_conf"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("etc/pf.conf mode got %+v", o)
	}
}

func TestV4CollectorTreatsAbsentOptionalFilesAsNotApplicable(t *testing.T) {
	mh := darwinplat.NewMemoryHost()
	b := (V4Collector{Host: mh, HostID: "mac-v4"}).Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["mac4.fmode.etc_crontab"]; o.State != domain.NotApplicable {
		t.Fatalf("absent /etc/crontab should be not applicable, got %+v", o)
	}

	// Permission failures must remain unknown rather than not applicable.
	denied := darwinplat.NewMemoryHost()
	denied.StatErrors = map[string]error{"/etc/crontab": errPermission}
	b = (V4Collector{Host: denied, HostID: "mac-v4"}).Collect(context.Background())
	byKey = map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["mac4.fmode.etc_crontab"]; o.State != domain.Unknown {
		t.Fatalf("unreadable /etc/crontab must stay unknown, got %+v", o)
	}
}

func TestV4CollectorClassifiesSysctlOIDAbsenceAndPermissionErrors(t *testing.T) {
	missingOID := darwinplat.NewMemoryHost()
	missingOID.SysctlData = darwinplat.SysctlInfo{
		IntSysctlErrors: map[string]string{"net.inet.ip.process_options": "enoent"},
	}
	b := (V4Collector{Host: missingOID, HostID: "mac-v4"}).Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["mac4.sysctl.net.inet.ip.process_options"]; o.State != domain.NotApplicable {
		t.Fatalf("absent sysctl OID should be not applicable, got %+v", o)
	}

	denied := darwinplat.NewMemoryHost()
	denied.SysctlData = darwinplat.SysctlInfo{
		IntSysctlErrors: map[string]string{"kern.maxproc": "eperm"},
	}
	b = (V4Collector{Host: denied, HostID: "mac-v4"}).Collect(context.Background())
	byKey = map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["mac4.sysctl.kern.maxproc"]; o.State != domain.Unknown || o.ReasonCode != domain.ReasonPermissionDenied {
		t.Fatalf("permission-denied sysctl must stay unknown, got %+v", o)
	}

	empty := darwinplat.NewMemoryHost()
	b = (V4Collector{Host: empty, HostID: "mac-v4"}).Collect(context.Background())
	byKey = map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["mac4.sysctl.net.inet.ip.process_options"]; o.State != domain.Unknown {
		t.Fatalf("unclassified missing sysctl must stay unknown, got %+v", o)
	}
}
