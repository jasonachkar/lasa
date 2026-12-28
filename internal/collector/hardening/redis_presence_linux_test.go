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

func TestRedisOnlyDeclaredIncludesAndAuthoritativePresence(t *testing.T) {
	for _, tt := range []struct {
		name, body, want string
		state            domain.State
	}{
		{"unused drop-in", "bind 127.0.0.1", "absent", domain.Observed},
		{"include", "include /etc/redis/redis.conf.d/*.conf", "configured", domain.Observed},
		{"ordered reset", "include /etc/redis/redis.conf.d/*.conf\nrequirepass ''", "absent", domain.Observed},
		{"quoted", "requirepass \"a=b#with spaces\"", "configured", domain.Observed},
		{"disabled", "requirepass disabled", "", domain.Unknown},
		{"override", "requirepass abc=def\nrequirepass", "absent", domain.Observed},
		{"acl", "requirepass abc\naclfile /etc/redis/users.acl", "", domain.Unknown},
		{"nopass", "requirepass abc\nuser default on nopass ~* +@all", "", domain.Unknown},
		{"cycle", "requirepass abc\ninclude /etc/redis/redis.conf", "", domain.Unknown},
		{"unknown include", "requirepass abc\ninclude /etc/redis/not-found.conf", "", domain.Unknown},
		{"invalid", "requirepass a b", "", domain.Unknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			dir := filepath.Join(tmp, "etc/redis")
			if err := os.MkdirAll(filepath.Join(dir, "redis.conf.d"), 0755); err != nil {
				t.Fatal(err)
			}
			for name, body := range map[string]string{"redis.conf": tt.body, "redis.conf.d/01-base.conf": "requirepass FixtureCanary016391"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			root := linux.FS{Root: tmp, Limit: 1 << 20}
			dirs, _, _ := resolveEffectiveConfig(root, "etc/redis/redis.conf")
			if strings.Contains(dirs["requirepass"], "FixtureCanary") {
				t.Error("cached raw credential")
			}
			b := (V4Collector{Root: root, HostID: "fixture"}).Collect(context.Background())
			for _, o := range b.Observations {
				if o.Key == "lnx4.cfg.redis_conf.requirepass" {
					if o.State != tt.state || o.Value != tt.want {
						t.Errorf("got state %s, expected %s %s", o.State, tt.state, tt.want)
					}
					return
				}
			}
			t.Fatal("missing result")
		})
	}
}
