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

func TestV4SettingsOfAbsentSoftwareAreNotApplicable(t *testing.T) {
	const key = "lnx4.cfg.redis_conf.requirepass"
	for _, tc := range []struct {
		name  string
		files []string
		want  domain.State
	}{
		{name: "not installed", files: []string{"usr/bin/true", "usr/sbin/true"}, want: domain.NotApplicable},
		{name: "program without a config", files: []string{"usr/bin/redis-server", "usr/sbin/true"}, want: domain.Unknown},
		{name: "no program directories to check", want: domain.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			for _, rel := range tc.files {
				p := filepath.Join(tmp, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, nil, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			b := V4Collector{Root: linux.FS{Root: tmp, Limit: 1 << 20}, HostID: "h"}.Collect(context.Background())
			for _, o := range b.Observations {
				if o.Key == key {
					if o.State != tc.want {
						t.Fatalf("got %+v", o)
					}
					return
				}
			}
			t.Fatal("no observation")
		})
	}
}
