//go:build linux

package workloads

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeCustomCertPEM(t *testing.T, cn string, bits int, notAfter time.Time, sigAlg x509.SignatureAlgorithm) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: cn},
		NotBefore:          time.Now().Add(-48 * time.Hour),
		NotAfter:           notAfter,
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCollectorFullWorkloadSuiteAndTLS(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Web & Proxy configs
	writeFixtureFile(t, root, "etc/nginx/nginx.conf", "http {\n include /etc/nginx/conf.d/*.conf;\n server_tokens on;\n}\n")
	writeFixtureFile(t, root, "etc/nginx/conf.d/site.conf", "server { ssl_protocols TLSv1 TLSv1.1; autoindex on; }\n")
	writeFixtureFile(t, root, "etc/apache2/apache2.conf", "IncludeOptional conf-enabled/*.conf\nTraceEnable On\nSSLProtocol +TLSv1\n")
	writeFixtureFile(t, root, "etc/apache2/conf-enabled/security.conf", "# included\n")
	writeFixtureFile(t, root, "etc/caddy/Caddyfile", "{\n auto_https off\n}\n")
	writeFixtureFile(t, root, "etc/haproxy/haproxy.cfg", "listen stats\n stats enable\n")
	writeFixtureFile(t, root, "etc/haproxy/conf.d/extra.cfg", "# extra\n")
	writeFixtureFile(t, root, "etc/traefik/traefik.yml", "api:\n  insecure: true\n")

	// Databases
	writeFixtureFile(t, root, "etc/postgresql/16/main/pg_hba.conf", "# comment\nhost all all 0.0.0.0/0 trust\n")
	writeFixtureFile(t, root, "etc/postgresql/16/main/postgresql.conf", "include_if_exists = 'conf.d/override.conf'\nssl = off\n")
	writeFixtureFile(t, root, "etc/postgresql/16/main/conf.d/override.conf", "ssl = 'off'\n")
	writeFixtureFile(t, root, "etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\nskip-grant-tables\nbind-address = 0.0.0.0\n")
	writeFixtureFile(t, root, "etc/mongod.conf", "security:\n  authorization: disabled\nnet:\n  bindIp: 0.0.0.0\n")

	// Caches
	writeFixtureFile(t, root, "etc/redis/redis.conf", "protected-mode no\nbind 0.0.0.0\n")
	writeFixtureFile(t, root, "etc/memcached.conf", "-l 0.0.0.0\n")

	// Search & Message Brokers
	writeFixtureFile(t, root, "etc/elasticsearch/elasticsearch.yml", "xpack:\n  security:\n    enabled: false\n")
	writeFixtureFile(t, root, "etc/opensearch/opensearch.yml", "plugins:\n  security:\n    disabled: true\n")
	writeFixtureFile(t, root, "etc/rabbitmq/rabbitmq.conf", "loopback_users.guest = false\n")
	writeFixtureFile(t, root, "etc/kafka/server.properties", "listeners=PLAINTEXT://0.0.0.0:9092\n")
	writeFixtureFile(t, root, "etc/mosquitto/mosquitto.conf", "allow_anonymous true\n")
	writeFixtureFile(t, root, "etc/mosquitto/conf.d/local.conf", "# extra\n")

	// File sharing
	writeFixtureFile(t, root, "etc/samba/smb.conf", "[share]\nguest ok = yes\nserver min protocol = NT1\n")
	writeFixtureFile(t, root, "etc/exports", "/srv/data *(rw,no_root_squash)\n")
	writeFixtureFile(t, root, "etc/exports.d/sub.exports", "# extra\n")
	writeFixtureFile(t, root, "etc/vsftpd.conf", "anonymous_enable=YES\nssl_enable=NO\n")

	// DNS & Mail
	writeFixtureFile(t, root, "etc/bind/named.conf.options", "options {\n allow-recursion { any; };\n allow-transfer { any; };\n};\n")
	writeFixtureFile(t, root, "etc/unbound/unbound.conf", "server:\n access-control: 0.0.0.0/0 allow\n")
	writeFixtureFile(t, root, "etc/dnsmasq.conf", "listen-address=0.0.0.0\n")
	writeFixtureFile(t, root, "etc/postfix/main.cf", "smtpd_tls_security_level = none\nmynetworks = 0.0.0.0/0\n")
	writeFixtureFile(t, root, "etc/dovecot/conf.d/10-ssl.conf", "ssl = no\n")
	writeFixtureFile(t, root, "etc/exim4/update-exim4.conf.conf", "dc_relay_nets='*'\n")

	// Observability & CI/CD
	writeFixtureFile(t, root, "etc/grafana/grafana.ini", "[auth.anonymous]\nenabled = true\n")
	writeFixtureFile(t, root, "etc/prometheus/prometheus.yml", "global:\n  scrape_interval: 15s\n")
	writeFixtureFile(t, root, "var/lib/jenkins/config.xml", "<hudson><useSecurity>false</useSecurity></hudson>\n")
	writeFixtureFile(t, root, "etc/gitlab-runner/config.toml", "[[runners]]\n  [runners.docker]\n    privileged = true\n")
	writeFixtureFile(t, root, "opt/actions-runner/.runner", "{}\n")
	writeFixtureFile(t, root, "opt/azdo-agent/.agent", "{}\n")

	// Virtualization
	writeFixtureFile(t, root, "etc/libvirt/libvirtd.conf", "listen_tcp = 1\nauth_tcp = \"none\"\n")
	writeFixtureFile(t, root, "etc/libvirt/qemu.conf", "vnc_listen = \"0.0.0.0\"\n")

	// TLS certificates: expired, expiring soon, weak key (1024-bit RSA) + weak SHA1 sig, privkey skipped, non-cert PEM skipped
	expiredPEM := makeCustomCertPEM(t, "expired.example", 2048, now.Add(-24*time.Hour), x509.SHA256WithRSA)
	soonPEM := makeCustomCertPEM(t, "soon.example", 2048, now.Add(5*24*time.Hour), x509.SHA256WithRSA)
	weakPEM := makeCustomCertPEM(t, "weak.example", 1024, now.Add(180*24*time.Hour), x509.SHA1WithRSA)
	writeFixtureFile(t, root, "etc/letsencrypt/live/site.example/cert.pem", string(expiredPEM))
	writeFixtureFile(t, root, "etc/nginx/ssl/soon.crt", string(soonPEM))
	writeFixtureFile(t, root, "etc/nginx/ssl/weak.pem", string(weakPEM))
	writeFixtureFile(t, root, "etc/nginx/ssl/privkey.pem", "-----BEGIN "+"PRIVATE KEY-----\nDUMMY\n-----END "+"PRIVATE KEY-----\n")
	writeFixtureFile(t, root, "etc/nginx/ssl/bad.crt", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	writeFixtureFile(t, root, "etc/nginx/ssl/ignore.txt", "not a cert")

	c := Collector{
		Root:   linux.FS{Root: root, Limit: 2 << 20},
		HostID: "host-1",
		Now:    func() time.Time { return now },
		Processes: []domain.Process{
			{ID: "p-prom", Name: "prometheus", Executable: "/usr/bin/prometheus", Identity: domain.Credentials{UID: [4]uint32{100, 100, 100, 100}}},
			{ID: "p-jenkins", Name: "jenkins", Executable: "/usr/bin/jenkins", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
			{ID: "p-nginx", Name: "nginx", Executable: "/usr/sbin/nginx"},
		},
		Sockets: []domain.Socket{
			{Address: "0.0.0.0", Port: 9090, State: "LISTEN", Owners: []string{"p-prom"}},
			{Address: "0.0.0.0", Port: 6379, State: "LISTEN"},
			{Address: "127.0.0.1", Port: 6379, State: "LISTEN"},
			{Address: "0.0.0.0", Port: 21, State: "ESTABLISHED"},
		},
	}
	if d := c.Descriptor(); d.ID != "workloads" || len(d.Features) == 0 {
		t.Fatalf("unexpected Descriptor: %+v", d)
	}

	b := c.Collect(context.Background())
	obs := map[string]string{}
	for _, o := range b.Observations {
		obs[o.Key] = o.Value
	}
	for _, want := range []struct{ k, v string }{
		{"tls.expired_certs_count", "1"},
		{"tls.expiring_soon_certs_count", "1"},
		{"tls.weak_sig_certs_count", "1"},
		{"tls.weak_key_certs_count", "1"},
		{"tls.plaintext_sensitive_listeners", "1"},
		{"workload.nginx.legacy_tls", "1"},
		{"workload.nginx.autoindex_on", "1"},
		{"workload.nginx.server_tokens_on", "1"},
		{"workload.apache.trace_enabled", "1"},
		{"workload.apache.legacy_tls", "1"},
		{"workload.haproxy.unauth_stats", "1"},
		{"workload.traefik.api_insecure", "1"},
		{"workload.caddy.auto_https_off", "1"},
		{"workload.postgresql.host_trust_auth", "1"},
		{"workload.postgresql.ssl_off", "1"},
		{"workload.mysql.skip_grant_tables", "1"},
		{"workload.mysql.public_bind", "1"},
		{"workload.mongodb.auth_disabled", "1"},
		{"workload.redis.protected_mode_off", "1"},
		{"workload.redis.unauth_public_bind", "1"},
		{"workload.memcached.public_bind", "1"},
		{"workload.elasticsearch.security_disabled", "1"},
		{"workload.opensearch.security_disabled", "1"},
		{"workload.rabbitmq.remote_guest", "1"},
		{"workload.kafka.plaintext_public", "1"},
		{"workload.mosquitto.anonymous_allowed", "1"},
		{"workload.samba.guest_or_smb1", "1"},
		{"workload.nfs.insecure_export", "1"},
		{"workload.vsftpd.insecure", "1"},
		{"workload.bind.open_recursion_or_transfer", "1"},
		{"workload.unbound.open_access", "1"},
		{"workload.dnsmasq.public_dns", "1"},
		{"workload.postfix.tls_off_or_open_relay", "1"},
		{"workload.dovecot.insecure_ssl_or_plaintext_auth", "1"},
		{"workload.exim.open_relay", "1"},
		{"workload.grafana.anonymous_auth", "1"},
		{"workload.prometheus.public_unauth", "1"},
		{"workload.jenkins.security_disabled", "1"},
		{"workload.gitlab_runner.privileged_or_sock", "1"},
		{"workload.github_runner.present", "1"},
		{"workload.azdo_agent.present", "1"},
		{"workload.libvirt.insecure_management", "1"},
	} {
		if obs[want.k] != want.v {
			t.Errorf("obs[%q] = %q, want %q", want.k, obs[want.k], want.v)
		}
	}

	// Cancelled context & nil root guard
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cb := c.Collect(cctx); cb.Coverage.Inconclusive == 0 {
		t.Fatal("expected inconclusive on cancelled Collect")
	}
	if nb := (Collector{}).Collect(context.Background()); nb.Coverage.Inconclusive == 0 {
		t.Fatal("expected inconclusive on nil Root")
	}

	// capList truncation
	if got := capList([]string{"a", "b", "c"}, 2); len(got) != 2 {
		t.Fatalf("expected capList to truncate to 2, got %v", got)
	}
}

func TestWorkloadsProcessFallbackMalformedYAMLAndParsers(t *testing.T) {
	// Process-only fallback (configs missing) + malformed YAML configs yield Unknown state
	root := t.TempDir()
	writeFixtureFile(t, root, "etc/traefik/traefik.yml", "api: [broken\n")
	writeFixtureFile(t, root, "etc/elasticsearch/elasticsearch.yml", "xpack: [broken\n")
	writeFixtureFile(t, root, "etc/opensearch/opensearch.yml", "plugins: [broken\n")
	// Nginx/Apache/Postgres with incomplete mandatory includes yield Unknown when no issue found
	writeFixtureFile(t, root, "etc/apache2/apache2.conf", "Include /etc/apache2/missing.conf\n")

	c := Collector{
		Root:   linux.FS{Root: root, Limit: 1 << 20},
		HostID: "h2",
		Processes: []domain.Process{
			{ID: "p1", Name: "nginx", Executable: "/usr/sbin/nginx"},
			{ID: "p2", Name: "mongod", Executable: "/usr/bin/mongod"},
			{ID: "p3", Name: "redis-server", Executable: "/usr/bin/redis-server"},
			{ID: "p4", Name: "Runner.Listener", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
			{ID: "p5", Name: "Agent.Worker", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}},
		},
	}
	b := c.Collect(context.Background())
	states := map[string]domain.State{}
	for _, o := range b.Observations {
		states[o.Key] = o.State
	}
	for _, key := range []string{
		"workload.nginx.legacy_tls",
		"workload.mongodb.auth_disabled",
		"workload.redis.protected_mode_off",
		"workload.traefik.api_insecure",
		"workload.elasticsearch.security_disabled",
		"workload.opensearch.security_disabled",
		"workload.apache.trace_enabled",
	} {
		if states[key] != domain.Unknown {
			t.Errorf("expected %s to be Unknown, got %v", key, states[key])
		}
	}

	// Process-only apache fallback when apache config is absent
	cApache := Collector{
		Root:      linux.FS{Root: t.TempDir()},
		HostID:    "h3",
		Processes: []domain.Process{{ID: "pa", Name: "httpd"}},
	}
	ba := cApache.Collect(context.Background())
	foundApacheUnknown := false
	for _, o := range ba.Observations {
		if o.Key == "workload.apache.legacy_tls" && o.State == domain.Unknown {
			foundApacheUnknown = true
		}
	}
	if !foundApacheUnknown {
		t.Fatal("expected apache process fallback to emit Unknown")
	}

	// ResolveIncludes edge cases: nil root, cycle, max depth, missing glob dir, missing include_dir, all styles
	if _, ok := ResolveIncludes(nil, "a.conf", "nginx"); ok {
		t.Fatal("nil root should fail ResolveIncludes")
	}
	incRoot := t.TempDir()
	// Cycle: a -> b -> a
	writeFixtureFile(t, incRoot, "etc/redis/a.conf", "include b.conf\n")
	writeFixtureFile(t, incRoot, "etc/redis/b.conf", "include /etc/redis/a.conf\n")
	docCyc, ok := ResolveIncludes(linux.FS{Root: incRoot}, "etc/redis/a.conf", "redis")
	if !ok || !docCyc.Completeness.CycleDetected {
		t.Fatalf("expected cycle detection, got ok=%v comp=%+v", ok, docCyc.Completeness)
	}
	// Depth overflow (> 5)
	for i := 0; i <= 7; i++ {
		name := "etc/d" + string(rune('0'+i)) + ".conf"
		next := "etc/d" + string(rune('0'+i+1)) + ".conf"
		writeFixtureFile(t, incRoot, name, "include /"+next+"\n")
	}
	docDepth, ok := ResolveIncludes(linux.FS{Root: incRoot}, "etc/d0.conf", "redis")
	if !ok || !docDepth.Completeness.BudgetExceeded || docDepth.Completeness.Complete {
		t.Fatalf("expected depth budget exceeded, got ok=%v comp=%+v", ok, docDepth.Completeness)
	}
	// Mandatory missing glob & missing include_dir & mysql !include/!includedir & mosquitto include_dir & postgres include_dir
	writeFixtureFile(t, incRoot, "etc/apache2/glob.conf", "Include /etc/apache2/no-such-dir/*.conf\n")
	docGlob, ok := ResolveIncludes(linux.FS{Root: incRoot}, "etc/apache2/glob.conf", "apache")
	if !ok || docGlob.Completeness.Complete || len(docGlob.Completeness.MissingIncludes) == 0 {
		t.Fatalf("expected missing glob include, got comp=%+v", docGlob.Completeness)
	}
	writeFixtureFile(t, incRoot, "etc/mosquitto/m.conf", "include_dir /etc/mosquitto/missing.d\n")
	docDir, ok := ResolveIncludes(linux.FS{Root: incRoot}, "etc/mosquitto/m.conf", "mosquitto")
	if !ok || docDir.Completeness.Complete || len(docDir.Completeness.InaccessibleIncludes) == 0 {
		t.Fatalf("expected missing include_dir, got comp=%+v", docDir.Completeness)
	}
	writeFixtureFile(t, incRoot, "etc/mysql/my.cnf", "!include extra.cnf\n!includedir /etc/mysql/conf.d\n")
	writeFixtureFile(t, incRoot, "etc/mysql/extra.cnf", "[mysqld]\n")
	writeFixtureFile(t, incRoot, "etc/mysql/conf.d/a.cnf", "bind-address = 127.0.0.1\n")
	if d, ok := ResolveIncludes(linux.FS{Root: incRoot}, "etc/mysql/my.cnf", "mysql"); !ok || d.Completeness.FilesRead != 3 {
		t.Fatalf("expected mysql includes to read 3 files, got ok=%v comp=%+v", ok, d.Completeness)
	}
	// ParseRedisDirectives requirepass never stored in map
	rDirs, hasPass := ParseRedisDirectives([]string{"# comment", "single", "requirepass supersecret", "bind 127.0.0.1"})
	if !hasPass || len(rDirs["requirepass"]) != 0 {
		t.Fatalf("expected requirepass boolean true without storing password: %v %+v", hasPass, rDirs)
	}
	// ParseBoundedYAML & yamlGet edge cases
	if _, err := ParseBoundedYAML(bytes.Repeat([]byte("a"), (1<<20)+1)); err == nil {
		t.Fatal("expected ParseBoundedYAML size cap error")
	}
	emptyY, err := ParseBoundedYAML([]byte(""))
	if err != nil || len(emptyY) != 0 {
		t.Fatalf("expected empty YAML map, got %v %v", emptyY, err)
	}
	ydoc := map[string]any{
		"flat.key": "direct",
		"nested":   map[string]any{"leaf": 42, "scalar": "x"},
	}
	if v, ok := yamlGet(ydoc, "flat.key"); !ok || v != "direct" {
		t.Fatalf("yamlGet direct key failed: %v %v", v, ok)
	}
	if v, ok := yamlGet(ydoc, "nested.leaf"); !ok || v != 42 {
		t.Fatalf("yamlGet nested key failed: %v %v", v, ok)
	}
	if _, ok := yamlGet(ydoc, "nested.scalar.deeper"); ok {
		t.Fatal("yamlGet through scalar must return false")
	}
	if _, ok := yamlGet(ydoc, "nested.missing"); ok {
		t.Fatal("yamlGet missing key must return false")
	}
}
