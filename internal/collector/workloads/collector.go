//go:build linux

// Package workloads provides bounded, non-executing, read-only security
// configuration adapters across major Linux server workloads:
//   - Web servers (Nginx, Apache, Caddy)
//   - Reverse proxies (HAProxy, Traefik)
//   - Databases (PostgreSQL, MySQL/MariaDB, MongoDB)
//   - Caches (Redis, Memcached)
//   - Search engines (Elasticsearch, OpenSearch)
//   - Message brokers (RabbitMQ, Kafka, Mosquitto)
//   - File sharing (Samba, NFS, vsftpd)
//   - DNS (BIND, Unbound, dnsmasq)
//   - Mail (Postfix, Dovecot, Exim)
//   - Observability (Prometheus, Grafana)
//   - CI/CD runners (Jenkins, GitLab Runner)
//   - Virtualization (libvirt, QEMU/KVM)
//
// SECURITY INVARIANT: Never reads private keys or exports configured passwords/tokens.
package workloads

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root      linux.Reader
	Inventory *PresenceInventory
	Processes []domain.Process
	Sockets   []domain.Socket
	HostID    string
	Now       func() time.Time
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "workloads",
		Version:  "3",
		Features: []string{"tls", "web", "proxies", "databases", "caches", "search", "brokers", "filesharing", "dns", "mail", "observability", "cicd", "virtualization"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("workloads", "read-only configuration and TLS posture across installed Linux workloads")
	defer collector.Finish(&b)
	if ctx.Err() != nil || c.Root == nil {
		b.Coverage.Inconclusive++
		return b
	}
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "workloads", st, now))
	}

	c.auditTLSPosture(&b, now)
	c.collectDeepWorkloadAdapters(&b, now)
	c.emitProvenWorkloadAbsence(&b, now)

	detected := []string{}
	weakWeb := []string{}
	weakDB := []string{}
	weakCache := []string{}
	weakSearchBroker := []string{}
	weakFileShare := []string{}
	weakDNSMail := []string{}
	weakObsCICD := []string{}
	weakVirt := []string{}

	read := func(rel string) (string, bool) {
		b.Coverage.Attempted++
		raw, err := c.Root.Read(rel)
		b.Coverage.Successful++
		if err != nil {
			return "", false
		}
		return string(raw), true
	}

	// 1. Web servers: Nginx, Apache/httpd, Caddy
	if txt, ok := read("etc/nginx/nginx.conf"); ok {
		detected = append(detected, "nginx")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "tlsv1 ") || strings.Contains(low, "tlsv1.1") || strings.Contains(low, "sslv3") {
			weakWeb = append(weakWeb, "nginx:legacy_tls")
		}
		if strings.Contains(low, "autoindex on") {
			weakWeb = append(weakWeb, "nginx:autoindex_on")
		}
		if strings.Contains(low, "server_tokens on") {
			weakWeb = append(weakWeb, "nginx:server_tokens_on")
		}
	}
	for _, ap := range []string{"etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"} {
		if txt, ok := read(ap); ok {
			detected = append(detected, "apache")
			low := strings.ToLower(stripComments(txt, "#"))
			if strings.Contains(low, "traceenable on") {
				weakWeb = append(weakWeb, "apache:trace_enable_on")
			}
			if strings.Contains(low, "sslprotocol") && (strings.Contains(low, "+tlsv1 ") || strings.Contains(low, "+sslv3")) {
				weakWeb = append(weakWeb, "apache:legacy_tls")
			}
			break
		}
	}
	if txt, ok := read("etc/caddy/Caddyfile"); ok {
		detected = append(detected, "caddy")
		if strings.Contains(strings.ToLower(stripComments(txt, "#")), "auto_https off") {
			weakWeb = append(weakWeb, "caddy:auto_https_off")
		}
	}

	// 2. Proxies: HAProxy, Traefik
	if txt, ok := read("etc/haproxy/haproxy.cfg"); ok {
		detected = append(detected, "haproxy")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "stats enable") && !strings.Contains(low, "stats auth") {
			weakWeb = append(weakWeb, "haproxy:unauthenticated_stats")
		}
	}
	if txt, ok := read("etc/traefik/traefik.yml"); ok {
		detected = append(detected, "traefik")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "insecure: true") {
			weakWeb = append(weakWeb, "traefik:api_insecure")
		}
	}

	// 3. Databases: PostgreSQL, MySQL/MariaDB, MongoDB
	if vers, _, err := c.Root.Names("etc/postgresql", 16); err == nil {
		for _, v := range vers {
			clusters, _, cerr := c.Root.Names("etc/postgresql/"+v, 16)
			if cerr != nil {
				continue
			}
			for _, cl := range clusters {
				detected = append(detected, "postgresql")
				if hba, ok := read("etc/postgresql/" + v + "/" + cl + "/pg_hba.conf"); ok {
					for _, line := range strings.Split(stripComments(hba, "#"), "\n") {
						fields := strings.Fields(strings.ToLower(line))
						if len(fields) >= 4 && fields[0] == "host" && fields[len(fields)-1] == "trust" {
							weakDB = append(weakDB, "postgresql:host_trust_auth")
							break
						}
					}
				}
				if pgc, ok := read("etc/postgresql/" + v + "/" + cl + "/postgresql.conf"); ok {
					low := strings.ToLower(stripComments(pgc, "#"))
					if strings.Contains(low, "ssl = off") || strings.Contains(low, "ssl=off") {
						weakDB = append(weakDB, "postgresql:ssl_off")
					}
				}
			}
		}
	}
	for _, my := range []string{"etc/mysql/mariadb.conf.d/50-server.cnf", "etc/mysql/mysql.conf.d/mysqld.cnf", "etc/mysql/my.cnf", "etc/my.cnf"} {
		if txt, ok := read(my); ok {
			detected = append(detected, "mysql")
			low := strings.ToLower(stripComments(txt, "#"))
			if strings.Contains(low, "skip-grant-tables") {
				weakDB = append(weakDB, "mysql:skip_grant_tables")
			}
			if strings.Contains(low, "bind-address") && strings.Contains(low, "0.0.0.0") {
				weakDB = append(weakDB, "mysql:bind_all_interfaces")
			}
			break
		}
	}
	if txt, ok := read("etc/mongod.conf"); ok {
		detected = append(detected, "mongodb")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "authorization: disabled") {
			weakDB = append(weakDB, "mongodb:auth_disabled")
		}
		if strings.Contains(low, "bindip: 0.0.0.0") && !strings.Contains(low, "authorization: enabled") {
			weakDB = append(weakDB, "mongodb:exposed_without_auth")
		}
	}

	// 4. Caches: Redis, Memcached
	cacheIncomplete := false
	for _, o := range b.Observations {
		switch o.Key {
		case "workload.redis.present":
			if o.State == domain.Observed && o.Value == "1" {
				detected = append(detected, "redis")
			} else if o.State == domain.Unknown {
				cacheIncomplete = true
			}
		case "workload.redis.protected_mode_off", "workload.redis.unauth_public_bind":
			if o.State != domain.Observed {
				cacheIncomplete = true
			} else if o.Value == "1" {
				if o.Key == "workload.redis.protected_mode_off" {
					weakCache = append(weakCache, "redis:protected_mode_no")
				} else {
					weakCache = append(weakCache, "redis:unauthenticated_non_loopback_bind")
				}
			}
		}
	}
	if txt, ok := read("etc/memcached.conf"); ok {
		detected = append(detected, "memcached")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "-l 0.0.0.0") {
			weakCache = append(weakCache, "memcached:bind_all_interfaces")
		}
	}

	// 5. Search & Message Brokers: Elasticsearch, OpenSearch, RabbitMQ, Kafka, Mosquitto
	if txt, ok := read("etc/elasticsearch/elasticsearch.yml"); ok {
		detected = append(detected, "elasticsearch")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "xpack.security.enabled: false") {
			weakSearchBroker = append(weakSearchBroker, "elasticsearch:security_disabled")
		}
	}
	if txt, ok := read("etc/opensearch/opensearch.yml"); ok {
		detected = append(detected, "opensearch")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "plugins.security.disabled: true") {
			weakSearchBroker = append(weakSearchBroker, "opensearch:security_disabled")
		}
	}
	if txt, ok := read("etc/rabbitmq/rabbitmq.conf"); ok {
		detected = append(detected, "rabbitmq")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "loopback_users.guest = false") || strings.Contains(low, "loopback_users = none") {
			weakSearchBroker = append(weakSearchBroker, "rabbitmq:remote_guest_enabled")
		}
	}
	if txt, ok := read("etc/kafka/server.properties"); ok {
		detected = append(detected, "kafka")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "plaintext://0.0.0.0") {
			weakSearchBroker = append(weakSearchBroker, "kafka:plaintext_public_listener")
		}
	}
	if txt, ok := read("etc/mosquitto/mosquitto.conf"); ok {
		detected = append(detected, "mosquitto")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "allow_anonymous true") {
			weakSearchBroker = append(weakSearchBroker, "mosquitto:allow_anonymous_true")
		}
	}

	// 6. File sharing: Samba, NFS, vsftpd
	if txt, ok := read("etc/samba/smb.conf"); ok {
		detected = append(detected, "samba")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "guest ok = yes") || strings.Contains(low, "public = yes") {
			weakFileShare = append(weakFileShare, "samba:guest_ok")
		}
		if strings.Contains(low, "nt1") || strings.Contains(low, "lanman") {
			weakFileShare = append(weakFileShare, "samba:legacy_smb1")
		}
	}
	if txt, ok := read("etc/exports"); ok {
		detected = append(detected, "nfs")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "no_root_squash") {
			weakFileShare = append(weakFileShare, "nfs:no_root_squash")
		}
		if strings.Contains(low, "*(rw") {
			weakFileShare = append(weakFileShare, "nfs:wildcard_rw_export")
		}
	}
	if txt, ok := read("etc/vsftpd.conf"); ok {
		detected = append(detected, "vsftpd")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "anonymous_enable=yes") {
			weakFileShare = append(weakFileShare, "vsftpd:anonymous_enabled")
		}
		if strings.Contains(low, "ssl_enable=no") {
			weakFileShare = append(weakFileShare, "vsftpd:ssl_disabled")
		}
	}

	// 7. DNS & Mail: BIND, Unbound, dnsmasq, Postfix, Dovecot, Exim
	for _, bp := range []string{"etc/bind/named.conf.options", "etc/named.conf"} {
		if txt, ok := read(bp); ok {
			detected = append(detected, "bind")
			low := strings.ToLower(stripComments(txt, "//"))
			if strings.Contains(low, "allow-recursion") && strings.Contains(low, "any") {
				weakDNSMail = append(weakDNSMail, "bind:open_recursion")
			}
			if strings.Contains(low, "allow-transfer") && strings.Contains(low, "any") {
				weakDNSMail = append(weakDNSMail, "bind:open_zone_transfer")
			}
			break
		}
	}
	if txt, ok := read("etc/postfix/main.cf"); ok {
		detected = append(detected, "postfix")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "smtpd_tls_security_level = none") || strings.Contains(low, "smtpd_tls_security_level=none") {
			weakDNSMail = append(weakDNSMail, "postfix:tls_disabled")
		}
		if strings.Contains(low, "0.0.0.0/0") && strings.Contains(low, "mynetworks") {
			weakDNSMail = append(weakDNSMail, "postfix:open_relay_mynetworks")
		}
	}
	if txt, ok := read("etc/dovecot/conf.d/10-ssl.conf"); ok {
		detected = append(detected, "dovecot")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "ssl = no") || strings.Contains(low, "ssl=no") {
			weakDNSMail = append(weakDNSMail, "dovecot:ssl_disabled")
		}
	}

	// 8. Observability & CI/CD: Grafana, Prometheus, Jenkins, GitLab Runner
	if txt, ok := read("etc/grafana/grafana.ini"); ok {
		detected = append(detected, "grafana")
		low := strings.ToLower(stripComments(txt, ";"))
		if strings.Contains(low, "[auth.anonymous]") && strings.Contains(low, "enabled = true") {
			weakObsCICD = append(weakObsCICD, "grafana:anonymous_auth_enabled")
		}
	}
	if _, ok := read("etc/prometheus/prometheus.yml"); ok {
		detected = append(detected, "prometheus")
	}
	if txt, ok := read("var/lib/jenkins/config.xml"); ok {
		detected = append(detected, "jenkins")
		if strings.Contains(strings.ToLower(txt), "<usesecurity>false</usesecurity>") {
			weakObsCICD = append(weakObsCICD, "jenkins:security_disabled")
		}
	}
	if txt, ok := read("etc/gitlab-runner/config.toml"); ok {
		detected = append(detected, "gitlab-runner")
		if strings.Contains(strings.ToLower(stripComments(txt, "#")), "privileged = true") {
			weakObsCICD = append(weakObsCICD, "gitlab-runner:privileged_docker_executor")
		}
	}

	// 9. Virtualization: libvirt, QEMU/KVM
	if txt, ok := read("etc/libvirt/libvirtd.conf"); ok {
		detected = append(detected, "libvirt")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, "listen_tcp = 1") || strings.Contains(low, `auth_tcp = "none"`) {
			weakVirt = append(weakVirt, "libvirt:insecure_tcp")
		}
	}
	if txt, ok := read("etc/libvirt/qemu.conf"); ok {
		detected = append(detected, "qemu")
		low := strings.ToLower(stripComments(txt, "#"))
		if strings.Contains(low, `vnc_listen = "0.0.0.0"`) {
			weakVirt = append(weakVirt, "qemu:vnc_listen_all")
		}
	}

	detected = dedupSorted(detected)
	fact("workload.detected_count", strconv.Itoa(len(detected)), "/etc", domain.Observed)
	if len(detected) > 0 {
		fact("workload.detected_list", strings.Join(detected, ","), "/etc", domain.Observed)
	}

	emitCat := func(name string, issues []string) {
		issues = dedupSorted(issues)
		fact("workload."+name+"_issues_count", strconv.Itoa(len(issues)), "/etc", domain.Observed)
		if len(issues) > 0 {
			fact("workload."+name+"_issues_detail", strings.Join(capList(issues, 10), ","), "/etc", domain.Observed)
		}
	}
	emitCat("web_proxy", weakWeb)
	emitCat("database", weakDB)
	if cacheIncomplete && len(weakCache) == 0 {
		fact("workload.cache_issues_count", "", "/etc", domain.Unknown)
	} else {
		emitCat("cache", weakCache)
	}
	emitCat("search_broker", weakSearchBroker)
	emitCat("fileshare", weakFileShare)
	emitCat("dns_mail", weakDNSMail)
	emitCat("obs_cicd", weakObsCICD)
	emitCat("virtualization", weakVirt)

	return b
}

func stripComments(raw, prefix string) string {
	var b strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, prefix) {
			continue
		}
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return b.String()
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func capList(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}
