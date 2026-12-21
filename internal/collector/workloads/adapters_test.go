//go:build linux

package workloads

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestDeepWorkloadAdaptersIncludesAndRuntimeAttribution(t *testing.T) {
	tmp := t.TempDir()
	write := func(rel, content string) {
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Nginx with legacy TLS inside included conf.d fragment (tests include resolution!)
	write("etc/nginx/nginx.conf", "http { include /etc/nginx/conf.d/*.conf; }\n")
	write("etc/nginx/conf.d/site.conf", "server { ssl_protocols TLSv1.1 TLSv1.2; autoindex on; }\n")
	// PostgreSQL with host trust and ssl off
	write("etc/postgresql/16/main/pg_hba.conf", "host all all 0.0.0.0/0 trust\n")
	write("etc/postgresql/16/main/postgresql.conf", "ssl = off\n")
	// GitLab Runner with privileged container
	write("etc/gitlab-runner/config.toml", "[[runners]]\n  [runners.docker]\n    privileged = true\n")
	// Prometheus config + public listener attributed via runtime sockets/processes
	write("etc/prometheus/prometheus.yml", "global:\n  scrape_interval: 15s\n")
	// libvirt with unauth TCP
	write("etc/libvirt/libvirtd.conf", "listen_tcp = 1\nauth_tcp = \"none\"\n")

	c := Collector{
		Root:   linux.FS{Root: tmp, Limit: 1 << 20},
		HostID: "h-wkl",
		Processes: []domain.Process{
			{ID: "p-prom", PID: 200, Name: "prometheus", Executable: "/usr/bin/prometheus", Identity: domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}}},
			{ID: "p-ghr", PID: 201, Name: "Runner.Listener", Executable: "/opt/actions-runner/bin/Runner.Listener", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
		},
		Sockets: []domain.Socket{
			{ID: "s-prom", Protocol: "tcp", Address: "0.0.0.0", Port: 9090, State: "LISTEN", Owners: []string{"p-prom"}},
		},
	}

	batch := c.Collect(context.Background())
	got := map[string]string{}
	for _, o := range batch.Observations {
		got[o.Key] = o.Value
	}

	want := map[string]string{
		"workload.nginx.present":                    "1",
		"workload.nginx.legacy_tls":                 "1",
		"workload.nginx.autoindex_on":               "1",
		"workload.postgresql.present":               "1",
		"workload.postgresql.host_trust_auth":       "1",
		"workload.postgresql.ssl_off":               "1",
		"workload.gitlab_runner.privileged_or_sock": "1",
		"workload.prometheus.public_unauth":         "1",
		"workload.github_runner.running_as_root":    "1",
		"workload.libvirt.insecure_management":      "1",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("observation %s = %q, want %q", k, got[k], w)
		}
	}
	if len(AdapterRegistry()) < 25 {
		t.Fatalf("expected >= 25 registered workload adapters, got %d", len(AdapterRegistry()))
	}
}

func TestStructuredWorkloadParsersSectionIsolationMalformedYAMLAndCycleSafety(t *testing.T) {
	tmp := t.TempDir()
	write := func(rel, content string) {
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Grafana: `enabled = true` in [metrics] while [auth.anonymous] has `enabled = false` -> MUST be 0!
	write("etc/grafana/grafana.ini", "[auth.anonymous]\nenabled = false\n[metrics]\nenabled = true\n")
	// 2. MongoDB: malformed YAML -> MUST yield Unknown (NEVER PASS / "0")!
	write("etc/mongod.conf", "security:\n  authorization: [broken_yaml\n")
	// 3. Redis: last-directive-wins (protected-mode no overridden by protected-mode yes + include)!
	write("etc/redis/redis.conf", "protected-mode no\ninclude /etc/redis/override.conf\n")
	write("etc/redis/override.conf", "protected-mode yes\n")
	// 4. Nginx: cyclic includes must terminate cleanly without infinite recursion!
	write("etc/nginx/nginx.conf", "include /etc/nginx/a.conf;\n")
	write("etc/nginx/a.conf", "include /etc/nginx/nginx.conf;\nserver { autoindex off; }\n")

	c := Collector{
		Root:   linux.FS{Root: tmp, Limit: 1 << 20},
		HostID: "h-struct",
	}
	batch := c.Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range batch.Observations {
		obs[o.Key] = o
	}
	if obs["workload.grafana.anonymous_auth"].Value != "0" {
		t.Fatalf("Grafana [metrics] enabled=true leaked into [auth.anonymous]: %+v", obs["workload.grafana.anonymous_auth"])
	}
	if obs["workload.mongodb.auth_disabled"].State != domain.Unknown {
		t.Fatalf("malformed MongoDB YAML must produce Unknown, got %+v", obs["workload.mongodb.auth_disabled"])
	}
	if obs["workload.redis.protected_mode_off"].Value != "0" {
		t.Fatalf("Redis include override protected-mode yes must win, got %+v", obs["workload.redis.protected_mode_off"])
	}
	if obs["workload.nginx.autoindex_on"].Value != "0" {
		t.Fatalf("cyclic Nginx include failed to parse cleanly: %+v", obs["workload.nginx.autoindex_on"])
	}
}

func FuzzWorkloadConfigParsers(f *testing.F) {
	f.Add([]byte("server { ssl_protocols TLSv1.2; autoindex off; }\n"))
	f.Add([]byte("[auth.anonymous]\nenabled = false\n"))
	f.Add([]byte("security:\n  authorization: enabled\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		lines := []string{string(data)}
		_ = ParseNginxDirectives(lines)
		_ = ParseINISections(lines, "#;")
		_, _ = ParseRedisDirectives(lines)
		_, _ = ParseBoundedYAML(data)
	})
}
