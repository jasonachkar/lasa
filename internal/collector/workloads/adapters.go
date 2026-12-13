package workloads

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// AdapterMetadata formally documents each workload security adapter's identity,
// discovery paths, runtime process attribution, privileges, and limitations.
type AdapterMetadata struct {
	ID            string
	Category      string
	ConfigPaths   []string
	IncludeDirs   []string
	ProcessTokens []string
	Ports         []uint16
	Limitations   string
}

// AdapterRegistry returns the complete list of supported non-executing,
// metadata/configuration-only Linux workload security adapters.
func AdapterRegistry() []AdapterMetadata {
	return []AdapterMetadata{
		{ID: "nginx", Category: "web", ConfigPaths: []string{"etc/nginx/nginx.conf"}, IncludeDirs: []string{"etc/nginx/conf.d", "etc/nginx/sites-enabled"}, ProcessTokens: []string{"nginx"}, Ports: []uint16{80, 443}, Limitations: "Static config + process/socket attribution; does not probe live HTTP endpoints."},
		{ID: "apache", Category: "web", ConfigPaths: []string{"etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"}, IncludeDirs: []string{"etc/apache2/conf-enabled", "etc/apache2/sites-enabled", "etc/httpd/conf.d"}, ProcessTokens: []string{"apache2", "httpd"}, Ports: []uint16{80, 443}, Limitations: "Static config + process/socket attribution; runtime .htaccess overrides not evaluated."},
		{ID: "caddy", Category: "web", ConfigPaths: []string{"etc/caddy/Caddyfile"}, ProcessTokens: []string{"caddy"}, Ports: []uint16{80, 443, 2019}, Limitations: "Caddyfile static assessment; dynamic JSON admin API config not queried."},
		{ID: "haproxy", Category: "proxy", ConfigPaths: []string{"etc/haproxy/haproxy.cfg"}, IncludeDirs: []string{"etc/haproxy/conf.d"}, ProcessTokens: []string{"haproxy"}, Ports: []uint16{80, 443, 8404}, Limitations: "Config-level TLS and stats authentication assessment."},
		{ID: "traefik", Category: "proxy", ConfigPaths: []string{"etc/traefik/traefik.yml", "etc/traefik/traefik.yaml"}, ProcessTokens: []string{"traefik"}, Ports: []uint16{80, 443, 8080}, Limitations: "Static YAML assessment; CLI flags and dynamic provider routes not evaluated."},
		{ID: "postgresql", Category: "database", ConfigPaths: []string{"etc/postgresql"}, ProcessTokens: []string{"postgres", "postmaster"}, Ports: []uint16{5432}, Limitations: "Inspects pg_hba.conf and postgresql.conf; never authenticates to database."},
		{ID: "mysql", Category: "database", ConfigPaths: []string{"etc/mysql/mariadb.conf.d/50-server.cnf", "etc/mysql/mysql.conf.d/mysqld.cnf", "etc/mysql/my.cnf", "etc/my.cnf"}, IncludeDirs: []string{"etc/mysql/conf.d", "etc/mysql/mariadb.conf.d"}, ProcessTokens: []string{"mysqld", "mariadbd"}, Ports: []uint16{3306}, Limitations: "Static config assessment; runtime SQL grants not queried."},
		{ID: "mongodb", Category: "database", ConfigPaths: []string{"etc/mongod.conf"}, ProcessTokens: []string{"mongod"}, Ports: []uint16{27017}, Limitations: "Static YAML configuration assessment; never connects to mongod."},
		{ID: "redis", Category: "cache", ConfigPaths: []string{"etc/redis/redis.conf", "etc/redis.conf"}, IncludeDirs: []string{"etc/redis/redis.conf.d"}, ProcessTokens: []string{"redis-server"}, Ports: []uint16{6379}, Limitations: "Static config + listener attribution; never authenticates or reads requirepass value."},
		{ID: "memcached", Category: "cache", ConfigPaths: []string{"etc/memcached.conf", "etc/sysconfig/memcached"}, ProcessTokens: []string{"memcached"}, Ports: []uint16{11211}, Limitations: "Static daemon flags + listener attribution."},
		{ID: "elasticsearch", Category: "search", ConfigPaths: []string{"etc/elasticsearch/elasticsearch.yml"}, ProcessTokens: []string{"elasticsearch"}, Ports: []uint16{9200, 9300}, Limitations: "Static elasticsearch.yml assessment; cluster API not queried."},
		{ID: "opensearch", Category: "search", ConfigPaths: []string{"etc/opensearch/opensearch.yml"}, ProcessTokens: []string{"opensearch"}, Ports: []uint16{9200, 9300}, Limitations: "Static opensearch.yml assessment."},
		{ID: "rabbitmq", Category: "messaging", ConfigPaths: []string{"etc/rabbitmq/rabbitmq.conf"}, ProcessTokens: []string{"beam.smp", "rabbitmq"}, Ports: []uint16{5672, 5671, 15672}, Limitations: "Static rabbitmq.conf assessment; management API not queried."},
		{ID: "kafka", Category: "messaging", ConfigPaths: []string{"etc/kafka/server.properties", "opt/kafka/config/server.properties"}, ProcessTokens: []string{"kafka"}, Ports: []uint16{9092, 9093}, Limitations: "Static server.properties listener and SASL/TLS check."},
		{ID: "mosquitto", Category: "messaging", ConfigPaths: []string{"etc/mosquitto/mosquitto.conf"}, IncludeDirs: []string{"etc/mosquitto/conf.d"}, ProcessTokens: []string{"mosquitto"}, Ports: []uint16{1883, 8883}, Limitations: "Static mosquitto.conf and conf.d assessment."},
		{ID: "samba", Category: "fileshare", ConfigPaths: []string{"etc/samba/smb.conf"}, ProcessTokens: []string{"smbd", "nmbd"}, Ports: []uint16{139, 445}, Limitations: "Static smb.conf assessment; registry-backed shares not evaluated."},
		{ID: "nfs", Category: "fileshare", ConfigPaths: []string{"etc/exports"}, IncludeDirs: []string{"etc/exports.d"}, ProcessTokens: []string{"nfsd", "rpc.mountd"}, Ports: []uint16{2049}, Limitations: "Static /etc/exports and /etc/exports.d assessment."},
		{ID: "vsftpd", Category: "fileshare", ConfigPaths: []string{"etc/vsftpd.conf", "etc/vsftpd/vsftpd.conf"}, ProcessTokens: []string{"vsftpd"}, Ports: []uint16{21}, Limitations: "Static vsftpd.conf assessment."},
		{ID: "bind", Category: "dns", ConfigPaths: []string{"etc/bind/named.conf.options", "etc/named.conf"}, ProcessTokens: []string{"named"}, Ports: []uint16{53}, Limitations: "Static named.conf options recursion/transfer check."},
		{ID: "unbound", Category: "dns", ConfigPaths: []string{"etc/unbound/unbound.conf"}, IncludeDirs: []string{"etc/unbound/unbound.conf.d"}, ProcessTokens: []string{"unbound"}, Ports: []uint16{53}, Limitations: "Static unbound.conf access-control and interface check."},
		{ID: "dnsmasq", Category: "dns", ConfigPaths: []string{"etc/dnsmasq.conf"}, IncludeDirs: []string{"etc/dnsmasq.d"}, ProcessTokens: []string{"dnsmasq"}, Ports: []uint16{53}, Limitations: "Static dnsmasq interface binding check."},
		{ID: "postfix", Category: "mail", ConfigPaths: []string{"etc/postfix/main.cf"}, ProcessTokens: []string{"master", "smtpd"}, Ports: []uint16{25, 587}, Limitations: "Static main.cf TLS and relay network assessment."},
		{ID: "dovecot", Category: "mail", ConfigPaths: []string{"etc/dovecot/dovecot.conf", "etc/dovecot/conf.d/10-ssl.conf", "etc/dovecot/conf.d/10-auth.conf"}, ProcessTokens: []string{"dovecot"}, Ports: []uint16{143, 993, 110, 995}, Limitations: "Static Dovecot TLS and plaintext auth assessment."},
		{ID: "exim", Category: "mail", ConfigPaths: []string{"etc/exim4/update-exim4.conf.conf", "etc/exim/exim.conf"}, ProcessTokens: []string{"exim", "exim4"}, Ports: []uint16{25, 587}, Limitations: "Static Exim relay and TLS config assessment."},
		{ID: "prometheus", Category: "observability", ConfigPaths: []string{"etc/prometheus/prometheus.yml"}, ProcessTokens: []string{"prometheus"}, Ports: []uint16{9090}, Limitations: "Static config + non-loopback listener attribution."},
		{ID: "grafana", Category: "observability", ConfigPaths: []string{"etc/grafana/grafana.ini"}, ProcessTokens: []string{"grafana", "grafana-server"}, Ports: []uint16{3000}, Limitations: "Static grafana.ini auth and TLS assessment."},
		{ID: "jenkins", Category: "cicd", ConfigPaths: []string{"var/lib/jenkins/config.xml"}, ProcessTokens: []string{"jenkins"}, Ports: []uint16{8080}, Limitations: "Static config.xml security and runtime user attribution."},
		{ID: "gitlab-runner", Category: "cicd", ConfigPaths: []string{"etc/gitlab-runner/config.toml"}, ProcessTokens: []string{"gitlab-runner"}, Ports: nil, Limitations: "Static config.toml privileged/socket-mount and runtime user assessment."},
		{ID: "github-runner", Category: "cicd", ConfigPaths: []string{"opt/actions-runner/.runner", "home/runner/actions-runner/.runner"}, ProcessTokens: []string{"Runner.Listener", "Runner.Worker"}, Ports: nil, Limitations: "Runtime execution identity and workspace presence check without reading tokens."},
		{ID: "azdo-agent", Category: "cicd", ConfigPaths: []string{"opt/azdo-agent/.agent", "opt/vsts-agent/.agent"}, ProcessTokens: []string{"Agent.Listener", "Agent.Worker"}, Ports: nil, Limitations: "Runtime execution identity check without reading PAT/OAuth credentials."},
		{ID: "libvirt", Category: "virtualization", ConfigPaths: []string{"etc/libvirt/libvirtd.conf", "etc/libvirt/qemu.conf"}, ProcessTokens: []string{"libvirtd", "virtqemud", "qemu-system-x86_64", "qemu-system-aarch64"}, Ports: []uint16{16509, 16514}, Limitations: "Static libvirtd.conf/qemu.conf assessment; never connects to libvirt socket."},
	}
}

// collectDeepWorkloadAdapters runs technology-specific, include-aware,
// runtime-attributed checks across all registered adapters and emits granular
// per-technology observations while preserving backward compatibility.
func (c Collector) collectDeepWorkloadAdapters(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "workloads", domain.Observed, at))
	}

	readWithIncludes := func(primary []string, incDirs []string) (string, string, bool) {
		var sb strings.Builder
		var primarySrc string
		found := false
		for _, p := range primary {
			if raw, err := c.Root.Read(p); err == nil {
				found = true
				if primarySrc == "" {
					primarySrc = "/" + p
				}
				sb.Write(raw)
				sb.WriteByte('\n')
			}
		}
		for _, dir := range incDirs {
			names, _, err := c.Root.Names(dir, 32)
			if err != nil {
				continue
			}
			sort.Strings(names)
			for _, n := range names {
				if raw, rerr := c.Root.Read(dir + "/" + n); rerr == nil {
					found = true
					if primarySrc == "" {
						primarySrc = "/" + dir + "/" + n
					}
					sb.Write(raw)
					sb.WriteByte('\n')
				}
			}
		}
		return sb.String(), primarySrc, found
	}

	// Build runtime process + non-loopback listener attribution maps.
	procRunning := map[string]bool{}
	procAsRoot := map[string]bool{}
	procPublicListener := map[string]bool{}
	publicOwners := map[string]bool{}
	for _, s := range c.Sockets {
		st := strings.ToLower(s.State)
		if st != "listen" && st != "listening" && st != "0a" && st != "bound" {
			continue
		}
		if s.Address == "127.0.0.1" || s.Address == "::1" || strings.HasPrefix(s.Address, "127.") {
			continue
		}
		for _, ow := range s.Owners {
			publicOwners[ow] = true
		}
	}
	for _, p := range c.Processes {
		n := strings.ToLower(p.Name)
		exe := strings.ToLower(filepath.Base(p.Executable))
		for _, tok := range []string{n, exe} {
			if tok == "" {
				continue
			}
			procRunning[tok] = true
			if p.Identity.UID[1] == 0 {
				procAsRoot[tok] = true
			}
			if publicOwners[p.ID] {
				procPublicListener[tok] = true
			}
		}
	}
	isRunning := func(tokens ...string) bool {
		for _, t := range tokens {
			if procRunning[strings.ToLower(t)] {
				return true
			}
		}
		return false
	}
	isRunningAsRoot := func(tokens ...string) bool {
		for _, t := range tokens {
			if procAsRoot[strings.ToLower(t)] {
				return true
			}
		}
		return false
	}
	hasPublicListener := func(tokens ...string) bool {
		for _, t := range tokens {
			if procPublicListener[strings.ToLower(t)] {
				return true
			}
		}
		return false
	}

	b01 := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}

	// Nginx (including conf.d and sites-enabled)
	if txt, src, ok := readWithIncludes([]string{"etc/nginx/nginx.conf"}, []string{"etc/nginx/conf.d", "etc/nginx/sites-enabled"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.nginx.present", "1", src)
		fact("workload.nginx.running", b01(isRunning("nginx")), src)
		fact("workload.nginx.legacy_tls", b01(strings.Contains(low, "tlsv1 ") || strings.Contains(low, "tlsv1.1") || strings.Contains(low, "sslv3")), src)
		fact("workload.nginx.autoindex_on", b01(strings.Contains(low, "autoindex on")), src)
		fact("workload.nginx.server_tokens_on", b01(strings.Contains(low, "server_tokens on")), src)
	}

	// Apache / httpd (including conf-enabled, sites-enabled, conf.d)
	if txt, src, ok := readWithIncludes([]string{"etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"}, []string{"etc/apache2/conf-enabled", "etc/apache2/sites-enabled", "etc/httpd/conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.apache.present", "1", src)
		fact("workload.apache.running", b01(isRunning("apache2", "httpd")), src)
		fact("workload.apache.trace_enabled", b01(strings.Contains(low, "traceenable on")), src)
		fact("workload.apache.legacy_tls", b01(strings.Contains(low, "sslprotocol") && (strings.Contains(low, "+tlsv1 ") || strings.Contains(low, "+tlsv1.1") || strings.Contains(low, "+sslv3"))), src)
	}

	// HAProxy & Traefik & Caddy
	if txt, src, ok := readWithIncludes([]string{"etc/haproxy/haproxy.cfg"}, []string{"etc/haproxy/conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.haproxy.present", "1", src)
		fact("workload.haproxy.unauth_stats", b01(strings.Contains(low, "stats enable") && !strings.Contains(low, "stats auth")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/traefik/traefik.yml", "etc/traefik/traefik.yaml"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.traefik.present", "1", src)
		fact("workload.traefik.api_insecure", b01(strings.Contains(low, "insecure: true")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/caddy/Caddyfile"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.caddy.present", "1", src)
		fact("workload.caddy.auto_https_off", b01(strings.Contains(low, "auto_https off")), src)
	}

	// PostgreSQL
	if vers, _, err := c.Root.Names("etc/postgresql", 16); err == nil && len(vers) > 0 {
		pgHostTrust, pgSSLOff := false, false
		pgSrc := "/etc/postgresql"
		for _, v := range vers {
			clusters, _, cerr := c.Root.Names("etc/postgresql/"+v, 16)
			if cerr != nil {
				continue
			}
			for _, cl := range clusters {
				if raw, rerr := c.Root.Read("etc/postgresql/" + v + "/" + cl + "/pg_hba.conf"); rerr == nil {
					pgSrc = "/etc/postgresql/" + v + "/" + cl + "/pg_hba.conf"
					for _, line := range strings.Split(stripComments(string(raw), "#"), "\n") {
						fields := strings.Fields(strings.ToLower(line))
						if len(fields) >= 4 && strings.HasPrefix(fields[0], "host") && fields[len(fields)-1] == "trust" {
							pgHostTrust = true
						}
					}
				}
				if raw, rerr := c.Root.Read("etc/postgresql/" + v + "/" + cl + "/postgresql.conf"); rerr == nil {
					low := strings.ToLower(stripComments(string(raw), "#"))
					if strings.Contains(low, "ssl = off") || strings.Contains(low, "ssl=off") {
						pgSSLOff = true
					}
				}
			}
		}
		fact("workload.postgresql.present", "1", pgSrc)
		fact("workload.postgresql.host_trust_auth", b01(pgHostTrust), pgSrc)
		fact("workload.postgresql.ssl_off", b01(pgSSLOff), pgSrc)
	}

	// MySQL / MariaDB (with includedir)
	if txt, src, ok := readWithIncludes([]string{"etc/mysql/mariadb.conf.d/50-server.cnf", "etc/mysql/mysql.conf.d/mysqld.cnf", "etc/mysql/my.cnf", "etc/my.cnf"}, []string{"etc/mysql/conf.d", "etc/mysql/mariadb.conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.mysql.present", "1", src)
		fact("workload.mysql.skip_grant_tables", b01(strings.Contains(low, "skip-grant-tables")), src)
		fact("workload.mysql.public_bind", b01(strings.Contains(low, "bind-address") && strings.Contains(low, "0.0.0.0")), src)
	}

	// MongoDB
	if txt, src, ok := readWithIncludes([]string{"etc/mongod.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.mongodb.present", "1", src)
		fact("workload.mongodb.auth_disabled", b01(strings.Contains(low, "authorization: disabled") || (strings.Contains(low, "bindip: 0.0.0.0") && !strings.Contains(low, "authorization: enabled"))), src)
	}

	// Redis & Memcached
	if txt, src, ok := readWithIncludes([]string{"etc/redis/redis.conf", "etc/redis.conf"}, []string{"etc/redis/redis.conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		hasAuth := strings.Contains(low, "requirepass ") || strings.Contains(low, "aclfile ")
		fact("workload.redis.present", "1", src)
		fact("workload.redis.protected_mode_off", b01(strings.Contains(low, "protected-mode no")), src)
		fact("workload.redis.unauth_public_bind", b01((strings.Contains(low, "bind 0.0.0.0") || hasPublicListener("redis-server")) && !hasAuth), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/memcached.conf", "etc/sysconfig/memcached"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.memcached.present", "1", src)
		fact("workload.memcached.public_bind", b01(strings.Contains(low, "-l 0.0.0.0") || hasPublicListener("memcached")), src)
	}

	// Elasticsearch / OpenSearch / RabbitMQ / Kafka / Mosquitto
	if txt, src, ok := readWithIncludes([]string{"etc/elasticsearch/elasticsearch.yml"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.elasticsearch.present", "1", src)
		fact("workload.elasticsearch.security_disabled", b01(strings.Contains(low, "xpack.security.enabled: false")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/opensearch/opensearch.yml"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.opensearch.present", "1", src)
		fact("workload.opensearch.security_disabled", b01(strings.Contains(low, "plugins.security.disabled: true")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/rabbitmq/rabbitmq.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.rabbitmq.present", "1", src)
		fact("workload.rabbitmq.remote_guest", b01(strings.Contains(low, "loopback_users.guest = false") || strings.Contains(low, "loopback_users = none")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/kafka/server.properties", "opt/kafka/config/server.properties"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.kafka.present", "1", src)
		fact("workload.kafka.plaintext_public", b01(strings.Contains(low, "plaintext://0.0.0.0")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/mosquitto/mosquitto.conf"}, []string{"etc/mosquitto/conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.mosquitto.present", "1", src)
		fact("workload.mosquitto.anonymous_allowed", b01(strings.Contains(low, "allow_anonymous true")), src)
	}

	// Samba, NFS, vsftpd
	if txt, src, ok := readWithIncludes([]string{"etc/samba/smb.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.samba.present", "1", src)
		fact("workload.samba.guest_or_smb1", b01(strings.Contains(low, "guest ok = yes") || strings.Contains(low, "public = yes") || strings.Contains(low, "nt1") || strings.Contains(low, "lanman")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/exports"}, []string{"etc/exports.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.nfs.present", "1", src)
		fact("workload.nfs.insecure_export", b01(strings.Contains(low, "no_root_squash") || strings.Contains(low, "*(rw")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/vsftpd.conf", "etc/vsftpd/vsftpd.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.vsftpd.present", "1", src)
		fact("workload.vsftpd.insecure", b01(strings.Contains(low, "anonymous_enable=yes") || strings.Contains(low, "ssl_enable=no")), src)
	}

	// DNS: BIND, Unbound, dnsmasq
	if txt, src, ok := readWithIncludes([]string{"etc/bind/named.conf.options", "etc/named.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "//"))
		fact("workload.bind.present", "1", src)
		fact("workload.bind.open_recursion_or_transfer", b01((strings.Contains(low, "allow-recursion") && strings.Contains(low, "any")) || (strings.Contains(low, "allow-transfer") && strings.Contains(low, "any"))), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/unbound/unbound.conf"}, []string{"etc/unbound/unbound.conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.unbound.present", "1", src)
		fact("workload.unbound.open_access", b01(strings.Contains(low, "access-control: 0.0.0.0/0 allow") || strings.Contains(low, "access-control: ::0/0 allow")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/dnsmasq.conf"}, []string{"etc/dnsmasq.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.dnsmasq.present", "1", src)
		fact("workload.dnsmasq.public_dns", b01(strings.Contains(low, "listen-address=0.0.0.0") && !strings.Contains(low, "bind-interfaces")), src)
	}

	// Mail: Postfix, Dovecot, Exim
	if txt, src, ok := readWithIncludes([]string{"etc/postfix/main.cf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.postfix.present", "1", src)
		fact("workload.postfix.tls_off_or_open_relay", b01(strings.Contains(low, "smtpd_tls_security_level = none") || strings.Contains(low, "smtpd_tls_security_level=none") || (strings.Contains(low, "0.0.0.0/0") && strings.Contains(low, "mynetworks"))), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/dovecot/dovecot.conf", "etc/dovecot/conf.d/10-ssl.conf", "etc/dovecot/conf.d/10-auth.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.dovecot.present", "1", src)
		fact("workload.dovecot.insecure_ssl_or_plaintext_auth", b01(strings.Contains(low, "ssl = no") || strings.Contains(low, "ssl=no") || strings.Contains(low, "disable_plaintext_auth = no")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/exim4/update-exim4.conf.conf", "etc/exim/exim.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.exim.present", "1", src)
		fact("workload.exim.open_relay", b01(strings.Contains(low, "dc_relay_nets='*'") || strings.Contains(low, "relay_from_hosts = *")), src)
	}

	// Observability: Grafana, Prometheus
	if txt, src, ok := readWithIncludes([]string{"etc/grafana/grafana.ini"}, nil); ok {
		low := strings.ToLower(stripComments(txt, ";"))
		fact("workload.grafana.present", "1", src)
		fact("workload.grafana.anonymous_auth", b01(strings.Contains(low, "[auth.anonymous]") && strings.Contains(low, "enabled = true")), src)
	}
	if _, src, ok := readWithIncludes([]string{"etc/prometheus/prometheus.yml"}, nil); ok {
		fact("workload.prometheus.present", "1", src)
		fact("workload.prometheus.public_unauth", b01(hasPublicListener("prometheus")), src)
	}

	// CI/CD: Jenkins, GitLab Runner, GitHub Actions Runner, Azure DevOps Agent
	if txt, src, ok := readWithIncludes([]string{"var/lib/jenkins/config.xml"}, nil); ok {
		low := strings.ToLower(txt)
		fact("workload.jenkins.present", "1", src)
		fact("workload.jenkins.security_disabled", b01(strings.Contains(low, "<usesecurity>false</usesecurity>") || isRunningAsRoot("jenkins")), src)
	}
	if txt, src, ok := readWithIncludes([]string{"etc/gitlab-runner/config.toml"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.gitlab_runner.present", "1", src)
		fact("workload.gitlab_runner.privileged_or_sock", b01(strings.Contains(low, "privileged = true") || strings.Contains(low, "/var/run/docker.sock")), src)
	}
	ghRunnerPresent := isRunning("Runner.Listener", "Runner.Worker")
	if !ghRunnerPresent {
		_, _, ghRunnerPresent = readWithIncludes([]string{"opt/actions-runner/.runner", "home/runner/actions-runner/.runner"}, nil)
	}
	if ghRunnerPresent {
		fact("workload.github_runner.present", "1", "process/workspace")
		fact("workload.github_runner.running_as_root", b01(isRunningAsRoot("Runner.Listener", "Runner.Worker")), "process/workspace")
	}
	azdoPresent := isRunning("Agent.Listener", "Agent.Worker")
	if !azdoPresent {
		_, _, azdoPresent = readWithIncludes([]string{"opt/azdo-agent/.agent", "opt/vsts-agent/.agent"}, nil)
	}
	if azdoPresent {
		fact("workload.azdo_agent.present", "1", "process/workspace")
		fact("workload.azdo_agent.running_as_root", b01(isRunningAsRoot("Agent.Listener", "Agent.Worker")), "process/workspace")
	}

	// Virtualization: libvirt / QEMU-KVM
	if txt, src, ok := readWithIncludes([]string{"etc/libvirt/libvirtd.conf", "etc/libvirt/qemu.conf"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.libvirt.present", "1", src)
		unauthTCP := strings.Contains(low, "listen_tcp = 1") && strings.Contains(low, `auth_tcp = "none"`)
		qemuRoot := strings.Contains(low, `user = "root"`) && strings.Contains(low, `security_driver = "none"`)
		fact("workload.libvirt.insecure_management", b01(unauthTCP || qemuRoot), src)
	}

	// Record total registered adapter count for transparency.
	fact("workload.adapters_registered", strconv.Itoa(len(AdapterRegistry())), linux.Source(c.Root, "etc"))
}
