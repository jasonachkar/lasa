//go:build linux

package workloads

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// AdapterMetadata formally documents each workload security adapter's identity,
// parser mode ("structured" vs "heuristic"), discovery paths, runtime process
// attribution, privileges, and explicit limitations.
type AdapterMetadata struct {
	ID            string
	Category      string
	ParserMode    string // "structured" (YAML/INI/directive parser) or "heuristic" (bounded line/pattern check)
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
		{ID: "nginx", Category: "web", ParserMode: "structured", ConfigPaths: []string{"etc/nginx/nginx.conf"}, IncludeDirs: []string{"etc/nginx/conf.d", "etc/nginx/sites-enabled"}, ProcessTokens: []string{"nginx"}, Ports: []uint16{80, 443}, Limitations: "Directive/include parser flattens server/location contexts; does not probe live HTTP endpoints."},
		{ID: "apache", Category: "web", ParserMode: "structured", ConfigPaths: []string{"etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"}, IncludeDirs: []string{"etc/apache2/conf-enabled", "etc/apache2/sites-enabled", "etc/httpd/conf.d"}, ProcessTokens: []string{"apache2", "httpd"}, Ports: []uint16{80, 443}, Limitations: "Include/directive parser; runtime .htaccess and <VirtualHost> scoping not fully modeled."},
		{ID: "caddy", Category: "web", ParserMode: "heuristic", ConfigPaths: []string{"etc/caddy/Caddyfile"}, ProcessTokens: []string{"caddy"}, Ports: []uint16{80, 443, 2019}, Limitations: "Heuristic Caddyfile static check; dynamic JSON admin API config not queried."},
		{ID: "haproxy", Category: "proxy", ParserMode: "heuristic", ConfigPaths: []string{"etc/haproxy/haproxy.cfg"}, IncludeDirs: []string{"etc/haproxy/conf.d"}, ProcessTokens: []string{"haproxy"}, Ports: []uint16{80, 443, 8404}, Limitations: "Heuristic config-level stats authentication check; per-frontend ACLs not modeled."},
		{ID: "traefik", Category: "proxy", ParserMode: "structured", ConfigPaths: []string{"etc/traefik/traefik.yml", "etc/traefik/traefik.yaml"}, ProcessTokens: []string{"traefik"}, Ports: []uint16{80, 443, 8080}, Limitations: "Structured YAML assessment; CLI flags and dynamic provider routes not evaluated."},
		{ID: "postgresql", Category: "database", ParserMode: "structured", ConfigPaths: []string{"etc/postgresql"}, ProcessTokens: []string{"postgres", "postmaster"}, Ports: []uint16{5432}, Limitations: "Parses pg_hba.conf rules and postgresql.conf includes; ALTER SYSTEM / live pg_settings not queried."},
		{ID: "mysql", Category: "database", ParserMode: "structured", ConfigPaths: []string{"etc/mysql/mariadb.conf.d/50-server.cnf", "etc/mysql/mysql.conf.d/mysqld.cnf", "etc/mysql/my.cnf", "etc/my.cnf"}, IncludeDirs: []string{"etc/mysql/conf.d", "etc/mysql/mariadb.conf.d"}, ProcessTokens: []string{"mysqld", "mariadbd"}, Ports: []uint16{3306}, Limitations: "Structured INI section/include parser; runtime SQL grants not queried."},
		{ID: "mongodb", Category: "database", ParserMode: "structured", ConfigPaths: []string{"etc/mongod.conf"}, ProcessTokens: []string{"mongod"}, Ports: []uint16{27017}, Limitations: "Structured YAML assessment; runtime CLI overrides and version defaults not probed."},
		{ID: "redis", Category: "cache", ParserMode: "structured", ConfigPaths: []string{"etc/redis/redis.conf", "etc/redis.conf"}, IncludeDirs: []string{"etc/redis/redis.conf.d"}, ProcessTokens: []string{"redis-server"}, Ports: []uint16{6379}, Limitations: "Directive/include parser; requirepass/aclfile presence does not validate password strength or runtime CONFIG SET overrides."},
		{ID: "memcached", Category: "cache", ParserMode: "heuristic", ConfigPaths: []string{"etc/memcached.conf", "etc/sysconfig/memcached"}, ProcessTokens: []string{"memcached"}, Ports: []uint16{11211}, Limitations: "Heuristic daemon flag + listener attribution."},
		{ID: "elasticsearch", Category: "search", ParserMode: "structured", ConfigPaths: []string{"etc/elasticsearch/elasticsearch.yml"}, ProcessTokens: []string{"elasticsearch"}, Ports: []uint16{9200, 9300}, Limitations: "Structured YAML elasticsearch.yml assessment; cluster API not queried."},
		{ID: "opensearch", Category: "search", ParserMode: "structured", ConfigPaths: []string{"etc/opensearch/opensearch.yml"}, ProcessTokens: []string{"opensearch"}, Ports: []uint16{9200, 9300}, Limitations: "Structured YAML opensearch.yml assessment."},
		{ID: "rabbitmq", Category: "messaging", ParserMode: "heuristic", ConfigPaths: []string{"etc/rabbitmq/rabbitmq.conf"}, ProcessTokens: []string{"beam.smp", "rabbitmq"}, Ports: []uint16{5672, 5671, 15672}, Limitations: "Heuristic rabbitmq.conf check; management API and erlang advanced.config not queried."},
		{ID: "kafka", Category: "messaging", ParserMode: "heuristic", ConfigPaths: []string{"etc/kafka/server.properties", "opt/kafka/config/server.properties"}, ProcessTokens: []string{"kafka"}, Ports: []uint16{9092, 9093}, Limitations: "Heuristic server.properties listener check."},
		{ID: "mosquitto", Category: "messaging", ParserMode: "heuristic", ConfigPaths: []string{"etc/mosquitto/mosquitto.conf"}, IncludeDirs: []string{"etc/mosquitto/conf.d"}, ProcessTokens: []string{"mosquitto"}, Ports: []uint16{1883, 8883}, Limitations: "Heuristic mosquitto.conf and conf.d check."},
		{ID: "samba", Category: "fileshare", ParserMode: "heuristic", ConfigPaths: []string{"etc/samba/smb.conf"}, ProcessTokens: []string{"smbd", "nmbd"}, Ports: []uint16{139, 445}, Limitations: "Heuristic smb.conf check; registry-backed shares not evaluated."},
		{ID: "nfs", Category: "fileshare", ParserMode: "heuristic", ConfigPaths: []string{"etc/exports"}, IncludeDirs: []string{"etc/exports.d"}, ProcessTokens: []string{"nfsd", "rpc.mountd"}, Ports: []uint16{2049}, Limitations: "Heuristic /etc/exports and /etc/exports.d check."},
		{ID: "vsftpd", Category: "fileshare", ParserMode: "heuristic", ConfigPaths: []string{"etc/vsftpd.conf", "etc/vsftpd/vsftpd.conf"}, ProcessTokens: []string{"vsftpd"}, Ports: []uint16{21}, Limitations: "Heuristic vsftpd.conf check."},
		{ID: "bind", Category: "dns", ParserMode: "heuristic", ConfigPaths: []string{"etc/bind/named.conf.options", "etc/named.conf"}, ProcessTokens: []string{"named"}, Ports: []uint16{53}, Limitations: "Heuristic named.conf options check; per-view ACLs not fully parsed."},
		{ID: "unbound", Category: "dns", ParserMode: "heuristic", ConfigPaths: []string{"etc/unbound/unbound.conf"}, IncludeDirs: []string{"etc/unbound/unbound.conf.d"}, ProcessTokens: []string{"unbound"}, Ports: []uint16{53}, Limitations: "Heuristic unbound.conf access-control check."},
		{ID: "dnsmasq", Category: "dns", ParserMode: "heuristic", ConfigPaths: []string{"etc/dnsmasq.conf"}, IncludeDirs: []string{"etc/dnsmasq.d"}, ProcessTokens: []string{"dnsmasq"}, Ports: []uint16{53}, Limitations: "Heuristic dnsmasq interface binding check."},
		{ID: "postfix", Category: "mail", ParserMode: "heuristic", ConfigPaths: []string{"etc/postfix/main.cf"}, ProcessTokens: []string{"master", "smtpd"}, Ports: []uint16{25, 587}, Limitations: "Heuristic main.cf TLS and relay check; master.cf overrides not modeled."},
		{ID: "dovecot", Category: "mail", ParserMode: "heuristic", ConfigPaths: []string{"etc/dovecot/dovecot.conf", "etc/dovecot/conf.d/10-ssl.conf", "etc/dovecot/conf.d/10-auth.conf"}, ProcessTokens: []string{"dovecot"}, Ports: []uint16{143, 993, 110, 995}, Limitations: "Heuristic Dovecot SSL and auth check."},
		{ID: "exim", Category: "mail", ParserMode: "heuristic", ConfigPaths: []string{"etc/exim4/update-exim4.conf.conf", "etc/exim/exim.conf"}, ProcessTokens: []string{"exim", "exim4"}, Ports: []uint16{25, 587}, Limitations: "Heuristic Exim relay check."},
		{ID: "prometheus", Category: "observability", ParserMode: "heuristic", ConfigPaths: []string{"etc/prometheus/prometheus.yml"}, ProcessTokens: []string{"prometheus"}, Ports: []uint16{9090}, Limitations: "Config presence + non-loopback listener attribution; web.config.file auth not parsed."},
		{ID: "grafana", Category: "observability", ParserMode: "structured", ConfigPaths: []string{"etc/grafana/grafana.ini"}, ProcessTokens: []string{"grafana", "grafana-server"}, Ports: []uint16{3000}, Limitations: "Structured INI [auth.anonymous] assessment; GF_* env overrides not read."},
		{ID: "jenkins", Category: "cicd", ParserMode: "heuristic", ConfigPaths: []string{"var/lib/jenkins/config.xml"}, ProcessTokens: []string{"jenkins"}, Ports: []uint16{8080}, Limitations: "Heuristic XML security flag and runtime user attribution."},
		{ID: "gitlab-runner", Category: "cicd", ParserMode: "heuristic", ConfigPaths: []string{"etc/gitlab-runner/config.toml"}, ProcessTokens: []string{"gitlab-runner"}, Ports: nil, Limitations: "Heuristic TOML privileged/socket-mount check."},
		{ID: "github-runner", Category: "cicd", ParserMode: "heuristic", ConfigPaths: []string{"opt/actions-runner/.runner", "home/runner/actions-runner/.runner"}, ProcessTokens: []string{"Runner.Listener", "Runner.Worker"}, Ports: nil, Limitations: "Runtime execution identity check without reading tokens."},
		{ID: "azdo-agent", Category: "cicd", ParserMode: "heuristic", ConfigPaths: []string{"opt/azdo-agent/.agent", "opt/vsts-agent/.agent"}, ProcessTokens: []string{"Agent.Listener", "Agent.Worker"}, Ports: nil, Limitations: "Runtime execution identity check without reading PAT/OAuth credentials."},
		{ID: "libvirt", Category: "virtualization", ParserMode: "heuristic", ConfigPaths: []string{"etc/libvirt/libvirtd.conf", "etc/libvirt/qemu.conf"}, ProcessTokens: []string{"libvirtd", "virtqemud", "qemu-system-x86_64", "qemu-system-aarch64"}, Ports: []uint16{16509, 16514}, Limitations: "Heuristic libvirtd.conf/qemu.conf check; never connects to libvirt socket."},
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

	factState := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "workloads", st, at))
	}

	// Nginx: genuine `include` directive resolution + structured directive token parser.
	if doc, ok := ResolveIncludes(c.Root, "etc/nginx/nginx.conf", "nginx"); ok {
		dirs := ParseNginxDirectives(doc.Lines)
		legacyTLS := false
		for _, args := range dirs["ssl_protocols"] {
			for _, tok := range args {
				if tok == "sslv2" || tok == "sslv3" || tok == "tlsv1" || tok == "tlsv1.0" || tok == "tlsv1.1" {
					legacyTLS = true
				}
			}
		}
		autoindexOn := false
		for _, args := range dirs["autoindex"] {
			if len(args) > 0 && args[0] == "on" {
				autoindexOn = true
			}
		}
		serverTokensOn := false
		for _, args := range dirs["server_tokens"] {
			if len(args) > 0 && args[0] == "on" {
				serverTokensOn = true
			}
		}
		fact("workload.nginx.present", "1", doc.PrimarySource)
		fact("workload.nginx.running", b01(isRunning("nginx")), doc.PrimarySource)
		st := domain.Observed
		if !doc.Completeness.Complete {
			st = domain.Unknown
		}
		if legacyTLS {
			fact("workload.nginx.legacy_tls", "1", doc.PrimarySource)
		} else {
			factState("workload.nginx.legacy_tls", "0", doc.PrimarySource, st)
		}
		if autoindexOn {
			fact("workload.nginx.autoindex_on", "1", doc.PrimarySource)
		} else {
			factState("workload.nginx.autoindex_on", "0", doc.PrimarySource, st)
		}
		if serverTokensOn {
			fact("workload.nginx.server_tokens_on", "1", doc.PrimarySource)
		} else {
			factState("workload.nginx.server_tokens_on", "0", doc.PrimarySource, st)
		}
	} else if isRunning("nginx") {
		fact("workload.nginx.present", "1", "process")
		factState("workload.nginx.legacy_tls", "", "process", domain.Unknown)
		factState("workload.nginx.autoindex_on", "", "process", domain.Unknown)
	}

	// Apache / httpd: genuine Include/IncludeOptional resolution + directive parser.
	apacheFound := false
	for _, ap := range []string{"etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"} {
		if doc, ok := ResolveIncludes(c.Root, ap, "apache"); ok {
			apacheFound = true
			traceOn := false
			legacyTLS := false
			for _, raw := range doc.Lines {
				s := strings.TrimSpace(raw)
				if s == "" || strings.HasPrefix(s, "#") {
					continue
				}
				fields := strings.Fields(s)
				if len(fields) < 2 {
					continue
				}
				switch strings.ToLower(fields[0]) {
				case "traceenable":
					traceOn = strings.EqualFold(fields[1], "on")
				case "sslprotocol":
					for _, tok := range fields[1:] {
						lt := strings.ToLower(tok)
						if lt == "+tlsv1" || lt == "tlsv1" || lt == "+tlsv1.1" || lt == "tlsv1.1" || lt == "+sslv3" || lt == "sslv3" {
							legacyTLS = true
						}
					}
				}
			}
			st := domain.Observed
			if !doc.Completeness.Complete {
				st = domain.Unknown
			}
			fact("workload.apache.present", "1", doc.PrimarySource)
			fact("workload.apache.running", b01(isRunning("apache2", "httpd")), doc.PrimarySource)
			if traceOn {
				fact("workload.apache.trace_enabled", "1", doc.PrimarySource)
			} else {
				factState("workload.apache.trace_enabled", "0", doc.PrimarySource, st)
			}
			if legacyTLS {
				fact("workload.apache.legacy_tls", "1", doc.PrimarySource)
			} else {
				factState("workload.apache.legacy_tls", "0", doc.PrimarySource, st)
			}
			break
		}
	}
	if !apacheFound && isRunning("apache2", "httpd") {
		fact("workload.apache.present", "1", "process")
		factState("workload.apache.trace_enabled", "", "process", domain.Unknown)
		factState("workload.apache.legacy_tls", "", "process", domain.Unknown)
	}

	// HAProxy & Traefik (structured YAML) & Caddy
	if txt, src, ok := readWithIncludes([]string{"etc/haproxy/haproxy.cfg"}, []string{"etc/haproxy/conf.d"}); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.haproxy.present", "1", src)
		fact("workload.haproxy.unauth_stats", b01(strings.Contains(low, "stats enable") && !strings.Contains(low, "stats auth")), src)
	}
	for _, tp := range []string{"etc/traefik/traefik.yml", "etc/traefik/traefik.yaml"} {
		if raw, err := c.Root.Read(tp); err == nil {
			fact("workload.traefik.present", "1", "/"+tp)
			if ydoc, yerr := ParseBoundedYAML(raw); yerr != nil {
				factState("workload.traefik.api_insecure", "", "/"+tp, domain.Unknown)
			} else {
				insec := false
				if v, exists := yamlGet(ydoc, "api.insecure"); exists {
					if bv, ok := v.(bool); ok && bv {
						insec = true
					}
				}
				fact("workload.traefik.api_insecure", b01(insec), "/"+tp)
			}
			break
		}
	}
	if txt, src, ok := readWithIncludes([]string{"etc/caddy/Caddyfile"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.caddy.present", "1", src)
		fact("workload.caddy.auto_https_off", b01(strings.Contains(low, "auto_https off")), src)
	}

	// PostgreSQL: per-cluster pg_hba.conf ordered rule parsing + postgresql.conf include resolution & last-value precedence.
	if vers, _, err := c.Root.Names("etc/postgresql", 16); err == nil && len(vers) > 0 {
		pgHostTrust, pgSSLOff := false, false
		pgSrc := "/etc/postgresql"
		pgComplete := true
		for _, v := range vers {
			clusters, _, cerr := c.Root.Names("etc/postgresql/"+v, 16)
			if cerr != nil {
				pgComplete = false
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
				if pgDoc, ok := ResolveIncludes(c.Root, "etc/postgresql/"+v+"/"+cl+"/postgresql.conf", "postgres"); ok {
					if !pgDoc.Completeness.Complete {
						pgComplete = false
					}
					sslVal := ""
					for _, line := range pgDoc.Lines {
						s := strings.TrimSpace(stripComments(line, "#"))
						if k, val, hasEq := strings.Cut(s, "="); hasEq && strings.EqualFold(strings.TrimSpace(k), "ssl") {
							sslVal = strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`))
						}
					}
					if sslVal == "off" || sslVal == "false" || sslVal == "0" {
						pgSSLOff = true
					}
				}
			}
		}
		fact("workload.postgresql.present", "1", pgSrc)
		st := domain.Observed
		if !pgComplete {
			st = domain.Unknown
		}
		if pgHostTrust {
			fact("workload.postgresql.host_trust_auth", "1", pgSrc)
		} else {
			factState("workload.postgresql.host_trust_auth", "0", pgSrc, st)
		}
		if pgSSLOff {
			fact("workload.postgresql.ssl_off", "1", pgSrc)
		} else {
			factState("workload.postgresql.ssl_off", "0", pgSrc, st)
		}
	}

	// MySQL / MariaDB: genuine !includedir/!include resolution + INI [mysqld]/[mariadb] section parser with last-value precedence!
	for _, myPath := range []string{"etc/mysql/mariadb.conf.d/50-server.cnf", "etc/mysql/mysql.conf.d/mysqld.cnf", "etc/mysql/my.cnf", "etc/my.cnf"} {
		if doc, ok := ResolveIncludes(c.Root, myPath, "mysql"); ok {
			secs := ParseINISections(doc.Lines, "#;")
			skipGrant := false
			pubBind := false
			for _, secName := range []string{"mysqld", "mariadb", "server", ""} {
				sec := secs[secName]
				if sec == nil {
					continue
				}
				if sec["skip-grant-tables"] != "" && sec["skip-grant-tables"] != "false" && sec["skip-grant-tables"] != "0" {
					skipGrant = true
				}
				if ba := strings.TrimSpace(sec["bind-address"]); ba == "0.0.0.0" || ba == "*" || ba == "::" {
					pubBind = true
				}
			}
			fact("workload.mysql.present", "1", doc.PrimarySource)
			fact("workload.mysql.skip_grant_tables", b01(skipGrant), doc.PrimarySource)
			fact("workload.mysql.public_bind", b01(pubBind), doc.PrimarySource)
			break
		}
	}

	// MongoDB: genuine bounded YAML parser (malformed YAML yields Unknown, never PASS!)
	if raw, err := c.Root.Read("etc/mongod.conf"); err == nil {
		fact("workload.mongodb.present", "1", "/etc/mongod.conf")
		if ydoc, yerr := ParseBoundedYAML(raw); yerr != nil {
			factState("workload.mongodb.auth_disabled", "", "/etc/mongod.conf", domain.Unknown)
		} else {
			authStr := ""
			if v, ok := yamlGet(ydoc, "security.authorization"); ok {
				authStr = strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			}
			bindStr := ""
			if v, ok := yamlGet(ydoc, "net.bindIp"); ok {
				bindStr = strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			}
			authDisabled := authStr == "disabled" || (strings.Contains(bindStr, "0.0.0.0") && authStr != "enabled")
			fact("workload.mongodb.auth_disabled", b01(authDisabled), "/etc/mongod.conf")
		}
	} else if isRunning("mongod") {
		fact("workload.mongodb.present", "1", "process")
		factState("workload.mongodb.auth_disabled", "", "process", domain.Unknown)
	}

	// A configured bind or a listener does not establish public reachability.
	redis, redisErr := ReadRedisConfig(c.Root)
	if redis.Source != "" || isRunning("redis-server") {
		src := redis.Source
		if src == "" {
			src = "process"
		}
		fact("workload.redis.present", "1", src)
		unknownRedis := func(key string) {
			o := domain.Fact(c.HostID, key, "", src, "workloads", domain.Unknown, at)
			switch {
			case errors.Is(redisErr, ErrIncludeBudget):
				o.ReasonCode = domain.ReasonBudgetExhausted
			case errors.Is(redisErr, os.ErrPermission):
				o.ReasonCode = domain.ReasonPermissionDenied
			case redisErr != nil && !errors.Is(redisErr, os.ErrNotExist):
				o.ReasonCode = domain.ReasonParseError
			default:
				o.ReasonCode = domain.ReasonMissingEvidence
			}
			o.Limitations = []string{"Check the selected Redis configuration and its include order locally. External ACLs and runtime overrides are outside this file check."}
			b.Observations = append(b.Observations, o)
		}
		if protected := redis.Values["protected-mode"]; protected != "" {
			fact("workload.redis.protected_mode_off", b01(protected == "no"), src)
		} else {
			unknownRedis("workload.redis.protected_mode_off")
		}
		visible, known := redis.nonLoopback()
		auth := redis.Values["requirepass"]
		listener := hasPublicListener("redis-server")
		if !known || (!visible && listener) || (visible && auth == "") {
			unknownRedis("workload.redis.unauth_public_bind")
		} else {
			fact("workload.redis.unauth_public_bind", b01(visible && auth == domain.PresenceAbsent), src)
		}
	}
	if txt, src, ok := readWithIncludes([]string{"etc/memcached.conf", "etc/sysconfig/memcached"}, nil); ok {
		low := strings.ToLower(stripComments(txt, "#"))
		fact("workload.memcached.present", "1", src)
		fact("workload.memcached.public_bind", b01(strings.Contains(low, "-l 0.0.0.0") || hasPublicListener("memcached")), src)
	}

	// Elasticsearch / OpenSearch (structured YAML) / RabbitMQ / Kafka / Mosquitto
	if raw, err := c.Root.Read("etc/elasticsearch/elasticsearch.yml"); err == nil {
		fact("workload.elasticsearch.present", "1", "/etc/elasticsearch/elasticsearch.yml")
		if ydoc, yerr := ParseBoundedYAML(raw); yerr != nil {
			factState("workload.elasticsearch.security_disabled", "", "/etc/elasticsearch/elasticsearch.yml", domain.Unknown)
		} else {
			secDis := false
			if v, ok := yamlGet(ydoc, "xpack.security.enabled"); ok {
				if bv, bok := v.(bool); bok && !bv {
					secDis = true
				}
			}
			fact("workload.elasticsearch.security_disabled", b01(secDis), "/etc/elasticsearch/elasticsearch.yml")
		}
	}
	if raw, err := c.Root.Read("etc/opensearch/opensearch.yml"); err == nil {
		fact("workload.opensearch.present", "1", "/etc/opensearch/opensearch.yml")
		if ydoc, yerr := ParseBoundedYAML(raw); yerr != nil {
			factState("workload.opensearch.security_disabled", "", "/etc/opensearch/opensearch.yml", domain.Unknown)
		} else {
			secDis := false
			if v, ok := yamlGet(ydoc, "plugins.security.disabled"); ok {
				if bv, bok := v.(bool); bok && bv {
					secDis = true
				}
			}
			fact("workload.opensearch.security_disabled", b01(secDis), "/etc/opensearch/opensearch.yml")
		}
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

	// Observability: Grafana (INI section-scoped), Prometheus
	if raw, err := c.Root.Read("etc/grafana/grafana.ini"); err == nil {
		secs := ParseINISections(strings.Split(string(raw), "\n"), ";#")
		anon := secs["auth.anonymous"]
		anonOn := anon != nil && strings.EqualFold(anon["enabled"], "true")
		fact("workload.grafana.present", "1", "/etc/grafana/grafana.ini")
		fact("workload.grafana.anonymous_auth", b01(anonOn), "/etc/grafana/grafana.ini")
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
