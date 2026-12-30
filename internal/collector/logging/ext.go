//go:build linux

package logging

import (
	"slices"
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
		f, t := parseRsyslogForwarding(raw)
		if f {
			remoteForward = true
		}
		if t {
			remoteTLS = true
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
			ntsEnabled = parseChronyNTS(raw)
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

// parseRsyslogForwarding inspects rsyslog config lines for remote forwarding
// and active TLS stream-driver configuration (ignoring StreamDriverMode=0 and
// comment-only references).
func parseRsyslogForwarding(raw []byte) (remoteForward, remoteTLS bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		clean, _, _ := strings.Cut(line, "#")
		s := strings.TrimSpace(clean)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)
		if strings.Contains(s, "@@") || strings.Contains(s, " @") || strings.Contains(low, "omfwd") {
			remoteForward = true
		}
		fields := strings.Fields(low)
		if len(fields) >= 2 {
			switch fields[0] {
			case "$actionsendstreamdrivermode":
				if fields[1] == "1" {
					remoteTLS = true
				}
			case "$actionsendstreamdriver":
				if fields[1] == "gtls" || fields[1] == "ossl" {
					remoteTLS = true
				}
			}
		}
		for _, tok := range strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(low)) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			key := strings.TrimSpace(k)
			val := strings.Trim(strings.TrimSpace(v), `"'`)
			switch key {
			case "streamdrivermode":
				if val == "1" {
					remoteTLS = true
				}
			case "streamdriver", "defaultnetstreamdriver":
				if val == "gtls" || val == "ossl" {
					remoteTLS = true
				}
			}
		}
	}
	return remoteForward, remoteTLS
}

// parseChronyNTS reports whether a chrony config enables NTS on a server, pool,
// or peer directive outside comments.
func parseChronyNTS(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		clean, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(strings.ToLower(clean))
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "server", "pool", "peer":
			if slices.Contains(fields[2:], "nts") {
				return true
			}
		}
	}
	return false
}
