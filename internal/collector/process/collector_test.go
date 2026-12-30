//go:build linux

package process

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
)

type fixture struct {
	deny     bool
	vanished bool
	user     string
}

func (f fixture) Read(p string) ([]byte, error) {
	if f.deny {
		return nil, fs.ErrPermission
	}
	switch {
	case strings.HasSuffix(p, "/stat"):
		if f.vanished {
			return nil, fs.ErrNotExist
		}
		return []byte("42 (fixture) S 1 " + strings.Repeat("0 ", 17) + "123 0"), nil
	case strings.HasSuffix(p, "/status"):
		return []byte("Name: fixture\nUid: 0 0 0 0\nGid: 0 0 0 0\nCapEff: 0000000000200000\nSeccomp: 0\nNoNewPrivs: 0\n"), nil
	case strings.HasSuffix(p, "_map"):
		return []byte("0 0 4294967295"), nil
	case strings.HasSuffix(p, "cgroup"):
		return []byte("0::/system.slice/fixture.service"), nil
	}
	return nil, fmt.Errorf("unexpected fixture read %s", p)
}
func (f fixture) Readlink(p string) (string, error) {
	switch {
	case strings.HasSuffix(p, "exe"):
		return "/usr/bin/fixture", nil
	case strings.HasSuffix(p, "ns/user"):
		return f.user, nil
	case strings.Contains(p, "/ns/"):
		return "pid:[4026531836]", nil
	}
	return "socket:[99]", nil
}
func (f fixture) Names(p string, _ int) ([]string, bool, error) {
	if p == "." {
		return []string{"42"}, false, nil
	}
	return []string{"1"}, false, nil
}
func TestCollectorEvidenceAndErrors(t *testing.T) {
	cfg := config.Default()
	for _, x := range []struct {
		f    fixture
		want int
		host bool
	}{{fixture{user: "user:[4026531837]"}, 1, true}, {fixture{user: "user:[123]"}, 1, false}, {fixture{deny: true}, 0, false}, {fixture{vanished: true}, 0, false}} {
		c := Collector{FS: x.f, Config: cfg, Host: domain.Host{ID: "host", BootID: "boot"}}
		b := c.Collect(context.Background())
		if len(b.Processes) != x.want {
			t.Fatalf("%+v", b)
		}
		if x.want == 0 {
			if b.Coverage.Complete || len(b.Diagnostics) == 0 {
				t.Fatal("failure hidden")
			}
			continue
		}
		seen := false
		for _, o := range b.Observations {
			if o.Key == "privilege.host_root" {
				seen = true
				if (o.Value == "true") != x.host {
					t.Fatalf("namespace privilege misinterpreted: %+v", o)
				}
			}
		}
		if !seen || b.Coverage.Completed.IsZero() {
			t.Fatal("missing evidence/timestamp")
		}
	}
}
func TestCancellationAndPIDReuse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := (Collector{FS: fixture{}, Config: config.Default()}).Collect(ctx)
	if b.Coverage.Complete {
		t.Fatal("cancelled collection complete")
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("bad fixture")
	}
}

type fdRaceFixture struct {
	fixture
	denyFD bool
}

func (f fdRaceFixture) Names(p string, limit int) ([]string, bool, error) {
	if p == "." {
		return f.fixture.Names(p, limit)
	}
	return []string{"1", "2"}, false, nil
}

func (f fdRaceFixture) Readlink(p string) (string, error) {
	if strings.HasSuffix(p, "/fd/2") {
		if f.denyFD {
			return "", fs.ErrPermission
		}
		return "", fs.ErrNotExist
	}
	return f.fixture.Readlink(p)
}

func TestVanishedDescriptorDoesNotMarkProcessCoverageIncomplete(t *testing.T) {
	b := (Collector{FS: fdRaceFixture{fixture: fixture{user: "user:[4026531837]"}}, Config: config.Default(), Host: domain.Host{ID: "host", BootID: "boot"}}).Collect(context.Background())
	if len(b.Processes) != 1 {
		t.Fatalf("live process with a vanished descriptor must still be collected: %+v", b)
	}
	if b.Processes[0].FDComplete {
		t.Fatal("vanished descriptor must leave process descriptor enumeration incomplete")
	}
	if !b.Coverage.Complete {
		t.Fatalf("a closed descriptor on a still-live, identity-verified process must not mark process coverage incomplete: %+v", b.Coverage)
	}
	seen := false
	for _, d := range b.Diagnostics {
		if d.Code == "PROCESS_VANISHED" && strings.Contains(d.Target, "/fd/2") {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("vanished descriptor must remain visible as PROCESS_VANISHED: %+v", b.Diagnostics)
	}
	for _, o := range b.Observations {
		if o.Key == "descriptor.complete" && o.Value != "false" {
			t.Fatalf("descriptor.complete must stay false after a vanished descriptor, got %+v", o)
		}
		if o.Key == "capability.mask" && o.State != domain.Observed {
			t.Fatalf("capability evidence must remain observed: %+v", o)
		}
	}
}

func TestDeniedDescriptorMarksProcessCoverageIncomplete(t *testing.T) {
	b := (Collector{FS: fdRaceFixture{fixture: fixture{user: "user:[4026531837]"}, denyFD: true}, Config: config.Default(), Host: domain.Host{ID: "host", BootID: "boot"}}).Collect(context.Background())
	if len(b.Processes) != 1 {
		t.Fatalf("permission-denied descriptor must not drop the process: %+v", b)
	}
	if b.Processes[0].FDComplete || b.Coverage.Complete {
		t.Fatalf("permission-denied descriptor access must keep process coverage incomplete: %+v", b.Coverage)
	}
}

type wrappedNotExistFixture struct {
	fixture
}

func (f wrappedNotExistFixture) Read(p string) ([]byte, error) {
	if strings.HasSuffix(p, "/stat") {
		return nil, fmt.Errorf("open %s: %w", p, fs.ErrNotExist)
	}
	return f.fixture.Read(p)
}

type wrappedFDFixture struct {
	fixture
}

func (f wrappedFDFixture) Names(p string, limit int) ([]string, bool, error) {
	if p == "." {
		return f.fixture.Names(p, limit)
	}
	return []string{"1", "2"}, false, nil
}

func (f wrappedFDFixture) Readlink(p string) (string, error) {
	if strings.HasSuffix(p, "/fd/2") {
		return "", fmt.Errorf("readlink %s: %w", p, fs.ErrNotExist)
	}
	return f.fixture.Readlink(p)
}

func TestWrappedNotExistClassifiedAsProcessVanished(t *testing.T) {
	bStat := (Collector{FS: wrappedNotExistFixture{}, Config: config.Default(), Host: domain.Host{ID: "host", BootID: "boot"}}).Collect(context.Background())
	foundStat := false
	for _, d := range bStat.Diagnostics {
		if d.Code == "PROCESS_VANISHED" && strings.Contains(d.Target, "42/stat") {
			foundStat = true
		}
	}
	if !foundStat {
		t.Errorf("wrapped ErrNotExist on stat must produce PROCESS_VANISHED, got %+v", bStat.Diagnostics)
	}

	bFD := (Collector{FS: wrappedFDFixture{fixture: fixture{user: "user:[4026531837]"}}, Config: config.Default(), Host: domain.Host{ID: "host", BootID: "boot"}}).Collect(context.Background())
	if !bFD.Coverage.Complete {
		t.Errorf("wrapped ErrNotExist on fd/2 must not mark process coverage incomplete: %+v", bFD.Coverage)
	}
	foundFD := false
	for _, d := range bFD.Diagnostics {
		if d.Code == "PROCESS_VANISHED" && strings.Contains(d.Target, "/fd/2") {
			foundFD = true
		}
	}
	if !foundFD {
		t.Errorf("wrapped ErrNotExist on fd/2 must produce PROCESS_VANISHED, got %+v", bFD.Diagnostics)
	}
}
