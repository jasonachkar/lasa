//go:build linux

package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestV4ProcessAccountingServiceEnablement(t *testing.T) {
	const key = "lnx4.service.process_accounting_enabled"
	for _, tc := range []struct {
		name, link string
		systemd    bool
		state      domain.State
		value      string
	}{
		{name: "debian unit", link: "multi-user.target.wants/acct.service", systemd: true, state: domain.Observed, value: "true"},
		{name: "rhel unit", link: "multi-user.target.wants/psacct.service", systemd: true, state: domain.Observed, value: "true"},
		{name: "sysinit unit", link: "sysinit.target.wants/acct.service", systemd: true, state: domain.Observed, value: "true"},
		{name: "not enabled", systemd: true, state: domain.Observed, value: "false"},
		{name: "no systemd", state: domain.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			if tc.systemd {
				if err := os.MkdirAll(filepath.Join(tmp, "etc/systemd/system"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if tc.link != "" {
				p := filepath.Join(tmp, "etc/systemd/system", tc.link)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				// systemctl enable creates a symlink; its target need not resolve.
				if err := os.Symlink("/lib/systemd/system/"+filepath.Base(p), p); err != nil {
					t.Fatal(err)
				}
			}
			b := V4Collector{Root: linux.FS{Root: tmp, Limit: 1 << 20}, HostID: "h"}.Collect(context.Background())
			for _, o := range b.Observations {
				if o.Key == key {
					if o.State != tc.state || o.Value != tc.value {
						t.Fatalf("got %+v", o)
					}
					return
				}
			}
			t.Fatal("no observation")
		})
	}
}
