//go:build linux

package logging

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// collectAuditNetlinkAndTelemetryExtensions gathers:
//   - Live read-only kernel audit Netlink status (AUDIT_GET)
//   - Remote syslog forwarding & TLS usage (/etc/rsyslog.conf, /etc/rsyslog.d/*)
//   - Chrony authenticated NTS usage
//   - Active security/EDR/FIM agent presence (falco, tetragon, wazuh-agentd, osqueryd, aide)
func (c Collector) collectAuditNetlinkAndTelemetryExtensions(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "logging", st, at))
	}

	// 1. Live read-only kernel audit status via NETLINK_AUDIT (only when scanning live root "/")
	if c.RootPath == "" || c.RootPath == "/" {
		st := queryKernelAuditStatus()
		if st.Observed {
			fact("audit.kernel_enabled", strconv.FormatUint(uint64(st.Enabled), 10), "netlink:audit", domain.Observed)
			fact("audit.kernel_immutable", bool01(st.Enabled == 2), "netlink:audit", domain.Observed)
			fact("audit.kernel_lost", strconv.FormatUint(uint64(st.Lost), 10), "netlink:audit", domain.Observed)
			fact("audit.kernel_backlog", strconv.FormatUint(uint64(st.Backlog), 10), "netlink:audit", domain.Observed)
			fact("audit.kernel_failure_mode", strconv.FormatUint(uint64(st.FailureMode), 10), "netlink:audit", domain.Observed)
		} else if st.PermissionDenied {
			o := domain.Fact(c.HostID, "audit.kernel_enabled", "unknown", "netlink:audit", "logging", domain.Unknown, at)
			o.ErrorCode = "PERMISSION_DENIED"
			b.Observations = append(b.Observations, o)
		}
	}

	// 2. Remote syslog forwarding & TLS posture
	remoteForward := false
	remoteTLS := false
	checkSyslog := func(raw []byte) {
		for _, line := range strings.Split(string(raw), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			low := strings.ToLower(s)
			if strings.Contains(s, "@@") || strings.Contains(s, " @") || strings.Contains(low, "omfwd") {
				remoteForward = true
			}
			if strings.Contains(low, "gtls") || strings.Contains(low, "ossl") || strings.Contains(low, `streamdriver="gtls"`) || strings.Contains(low, "streamdrivermode") {
				remoteTLS = true
			}
		}
	}
	if raw, err := c.Root.Read("etc/rsyslog.conf"); err == nil {
		checkSyslog(raw)
	}
	if names, _, err := c.Root.Names("etc/rsyslog.d", 64); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				if raw, rerr := c.Root.Read("etc/rsyslog.d/" + n); rerr == nil {
					checkSyslog(raw)
				}
			}
		}
	}
	fact("log.remote_forwarding", bool01(remoteForward), "/etc/rsyslog.conf", domain.Observed)
	fact("log.remote_forwarding_tls", bool01(remoteTLS), "/etc/rsyslog.conf", domain.Observed)

	// 3. Chrony NTS (Network Time Security) check
	ntsEnabled := false
	for _, p := range []string{"etc/chrony/chrony.conf", "etc/chrony.conf"} {
		if raw, err := c.Root.Read(p); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				s := strings.TrimSpace(line)
				if s == "" || strings.HasPrefix(s, "#") {
					continue
				}
				fields := strings.Fields(strings.ToLower(s))
				for _, f := range fields {
					if f == "nts" {
						ntsEnabled = true
					}
				}
			}
			break
		}
	}
	fact("time.nts_enabled", bool01(ntsEnabled), "/etc/chrony", domain.Observed)

	// 4. Security / EDR / runtime monitoring agents running
	agents := []string{}
	for _, ag := range []string{"falco", "tetragon", "wazuh-agentd", "osqueryd", "auditbeat", "filebeat"} {
		if c.hasProcess(ag) {
			agents = append(agents, ag)
		}
	}
	fact("log.security_agents_count", strconv.Itoa(len(agents)), "/proc", domain.Observed)
	if len(agents) > 0 {
		fact("log.security_agents_active", strings.Join(agents, ","), "/proc", domain.Observed)
	}
}
