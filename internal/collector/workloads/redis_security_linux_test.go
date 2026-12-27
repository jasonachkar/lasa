//go:build linux

package workloads

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestRedisDoesNotRetainRawSettings(t *testing.T) {
	lines := []string{"masterauth FixtureRedis218", "requirepass FixtureRedis218", "user default >FixtureRedis218", "tls-key-file-pass FixtureRedis218", "custom-setting FixtureRedis218", "bind 127.0.0.1"}
	dirs, _ := ParseRedisDirectives(lines)
	doc, _ := ResolveIncludes(fakeFS{"etc/redis/redis.conf": []byte(strings.Join(lines, "\n"))}, "etc/redis/redis.conf", "redis")
	if strings.Contains(fmt.Sprint(dirs, doc), "FixtureRedis218") {
		t.Error("redis parser retained unknown or sensitive values")
	}
}

func TestRedisIncompleteVisibilityDoesNotEstablishProtection(t *testing.T) {
	for _, tc := range []struct {
		body string
		want domain.State
		v    string
	}{
		{"bind 192.0.2.1\nprotected-mode no", domain.Observed, "1"},
		{"bind 0.0.0.0\nrequirepass abc\ninclude /etc/redis/missing.conf", domain.Unknown, ""},
		{"bind 0.0.0.0\naclfile /etc/redis/users.acl", domain.Unknown, ""},
		{"bind 0.0.0.0\nrequirepass abc\nuser default on nopass", domain.Unknown, ""},
		{"bind 0.0.0.0\nrequirepass a=b", domain.Observed, "0"},
		{"bind 0.0.0.0\nrequirepass ''", domain.Observed, "1"},
		{"protected-mode yes", domain.Unknown, ""},
	} {
		c := Collector{Root: fakeFS{"etc/redis/redis.conf": []byte(tc.body)}, HostID: "fixture"}
		got := map[string]domain.Observation{}
		for _, o := range c.Collect(context.Background()).Observations {
			got[o.Key] = o
		}
		if o := got["workload.redis.unauth_public_bind"]; o.State != tc.want || o.Value != tc.v {
			t.Errorf("got %s %s, want %s %s", o.State, o.Value, tc.want, tc.v)
		}
	}
}

func TestRedisIncompleteIncludeBudgetIsReported(t *testing.T) {
	fs := fakeFS{"etc/redis/redis.conf": []byte("protected-mode yes\nbind 10.1.1.2\nrequirepass \"fixture\"\ninclude /etc/redis/conf.d/*.conf")}
	for i := 0; i < maxIncludeFiles; i++ {
		fs[fmt.Sprintf("etc/redis/conf.d/%03d.conf", i)] = []byte("# test")
	}
	c := Collector{Root: fs, HostID: "fixture"}
	found := false
	for _, o := range c.Collect(context.Background()).Observations {
		if o.Key == "workload.redis.unauth_public_bind" {
			found = true
			if o.State != domain.Unknown || o.ReasonCode != domain.ReasonBudgetExhausted {
				t.Errorf("incomplete parsing lost its reason, state=%s code=%s", o.State, o.ReasonCode)
			}
		}
	}
	if !found {
		t.Fatal("missing incomplete evidence")
	}
}
