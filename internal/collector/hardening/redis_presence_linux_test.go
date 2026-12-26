//go:build linux

package hardening

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestRedisRequirePassEmptyDisabledAndAbsentStayAbsent(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{name: "missing directive", body: "bind 127.0.0.1\n", want: domain.PresenceAbsent},
		{name: "commented", body: "# requirepass LASA_SYNTH_VAL_commented1\n", want: domain.PresenceAbsent},
		{name: "empty value", body: "requirepass\n", want: domain.PresenceAbsent},
		{name: "quoted empty", body: "requirepass \"\"\n", want: domain.PresenceAbsent},
		{name: "whitespace only", body: "requirepass    \n", want: domain.PresenceAbsent},
		{name: "later empty overrides", body: "requirepass LASA_SYNTH_VAL_firstvalue\nrequirepass \"\"\n", want: domain.PresenceAbsent},
		{name: "configured", body: "requirepass LASA_SYNTH_VAL_present99\n", want: domain.PresenceConfigured},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			path := filepath.Join(tmp, "etc/redis")
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "redis.conf"), []byte(tc.body), 0o640); err != nil {
				t.Fatal(err)
			}
			c := V4Collector{Root: linux.FS{Root: tmp, Limit: 1 << 20}, HostID: "lnx-redis"}
			b := c.Collect(context.Background())
			var got domain.Observation
			for _, o := range b.Observations {
				if o.Key == "lnx4.cfg.redis_conf.requirepass" {
					got = o
					break
				}
			}
			if got.State != domain.Observed || got.Value != tc.want {
				t.Fatalf("requirepass presence got %+v want %s", got, tc.want)
			}
			if strings.Contains(got.Value, "LASA_SYNTH_") {
				t.Fatal("collector stored a Redis credential value")
			}
		})
	}
}
