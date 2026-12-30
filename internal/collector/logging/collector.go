//go:build linux

// Package logging audits Linux auditing (auditd), systemd-journald persistence,
// syslog daemons, logrotate, /var/log permissions, and time synchronization.
package logging

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type StatFunc func(rel string) (os.FileInfo, error)

type Collector struct {
	Root      linux.Reader
	RootPath  string
	Stat      StatFunc
	Processes []domain.Process
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "logging",
		Version:  "1",
		Features: []string{"auditd", "journald", "syslog", "logrotate", "timesync"},
	}
}

func (c Collector) stat(rel string) (os.FileInfo, error) {
	if c.Stat != nil {
		return c.Stat(rel)
	}
	root := c.RootPath
	if root == "" {
		root = "/"
	}
	return os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
}

func (c Collector) hasProcess(names ...string) bool {
	for _, p := range c.Processes {
		base := filepath.Base(p.Executable)
		for _, n := range names {
			if p.Name == n || base == n {
				return true
			}
		}
	}
	return false
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("logging", "read-only auditd, journald, syslog, logrotate, and time-sync assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "logging", state, at))
	}

	// 1. auditd presence, running state, config, and rules
	b.Coverage.Attempted++
	auditdRunning := c.hasProcess("auditd")
	auditdInstalled := auditdRunning
	auditUnknown := false
	auditPerm := false
	if _, err := c.stat("etc/audit/auditd.conf"); err == nil {
		auditdInstalled = true
	} else if errors.Is(err, os.ErrPermission) {
		auditUnknown = true
		auditPerm = true
	} else if c.Root != nil {
		if _, rerr := c.Root.Read("etc/audit/auditd.conf"); rerr == nil {
			auditdInstalled = true
		} else if errors.Is(rerr, os.ErrPermission) {
			auditUnknown = true
			auditPerm = true
		} else if !errors.Is(rerr, os.ErrNotExist) {
			auditUnknown = true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		auditUnknown = true
	}
	if auditdInstalled {
		fact("audit.installed", "1", "/etc/audit/auditd.conf", domain.Observed)
	} else if auditUnknown {
		o := domain.Fact(c.HostID, "audit.installed", "", "/etc/audit/auditd.conf", "logging", domain.Unknown, at)
		if auditPerm {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
	} else {
		fact("audit.installed", "0", "/etc/audit/auditd.conf", domain.Observed)
	}
	fact("audit.running", bool01(auditdRunning), "/proc", domain.Observed)

	if raw, err := c.Root.Read("etc/audit/auditd.conf"); err == nil {
		b.Coverage.Successful++
		conf := parseKeyVal(string(raw))
		if v := conf["max_log_file_action"]; v != "" {
			fact("audit.max_log_file_action", v, "/etc/audit/auditd.conf", domain.Observed)
		}
		if v := conf["space_left_action"]; v != "" {
			fact("audit.space_left_action", v, "/etc/audit/auditd.conf", domain.Observed)
		}
	} else if auditdInstalled {
		b.Coverage.Inconclusive++
		obs := domain.Fact(c.HostID, "audit.max_log_file_action", "unknown", "/etc/audit/auditd.conf", "logging", domain.Unknown, at)
		obs.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, obs)
	} else {
		b.Coverage.Successful++
		fact("audit.max_log_file_action", "auditd_not_installed", "/etc/audit/auditd.conf", domain.NotApplicable)
		fact("audit.space_left_action", "auditd_not_installed", "/etc/audit/auditd.conf", domain.NotApplicable)
	}

	// Parse audit rules from /etc/audit/rules.d/*.rules or /etc/audit/audit.rules
	ruleLines := []string{}
	rulesReadable := false
	rulesDenied := false
	if names, _, err := c.Root.Names("etc/audit/rules.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".rules") {
				continue
			}
			if raw, rerr := c.Root.Read("etc/audit/rules.d/" + n); rerr == nil {
				rulesReadable = true
				ruleLines = append(ruleLines, activeLines(string(raw))...)
			} else if !errors.Is(rerr, os.ErrNotExist) {
				rulesDenied = true
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		rulesDenied = true
	}
	if len(ruleLines) == 0 && !rulesDenied {
		if raw, err := c.Root.Read("etc/audit/audit.rules"); err == nil {
			rulesReadable = true
			ruleLines = append(ruleLines, activeLines(string(raw))...)
		} else if !errors.Is(err, os.ErrNotExist) {
			rulesDenied = true
		}
	}

	if rulesReadable && !rulesDenied {
		immutable := false
		hasIdentity := false
		hasSudo := false
		hasModules := false
		for _, l := range ruleLines {
			low := strings.ToLower(l)
			fields := strings.Fields(low)
			if (len(fields) >= 2 && fields[0] == "-e" && fields[1] == "2") || (len(fields) >= 1 && fields[0] == "-e2") {
				immutable = true
			}
			if strings.Contains(low, "/etc/passwd") || strings.Contains(low, "/etc/shadow") || strings.Contains(low, "identity") {
				hasIdentity = true
			}
			if strings.Contains(low, "/etc/sudoers") || strings.Contains(low, "scope") {
				hasSudo = true
			}
			if strings.Contains(low, "init_module") || strings.Contains(low, "finit_module") || strings.Contains(low, "modules") {
				hasModules = true
			}
		}
		fact("audit.rule_count", strconv.Itoa(len(ruleLines)), "/etc/audit/rules.d", domain.Observed)
		fact("audit.immutable", bool01(immutable), "/etc/audit/rules.d", domain.Observed)
		fact("audit.covers_identity", bool01(hasIdentity), "/etc/audit/rules.d", domain.Observed)
		fact("audit.covers_sudo", bool01(hasSudo), "/etc/audit/rules.d", domain.Observed)
		fact("audit.covers_modules", bool01(hasModules), "/etc/audit/rules.d", domain.Observed)
	} else if rulesDenied || auditdInstalled {
		for _, k := range []string{"audit.rule_count", "audit.immutable", "audit.covers_identity", "audit.covers_sudo", "audit.covers_modules"} {
			o := domain.Fact(c.HostID, k, "unknown", "/etc/audit/rules.d", "logging", domain.Unknown, at)
			o.ErrorCode = "PERMISSION_DENIED"
			b.Observations = append(b.Observations, o)
		}
	}

	// 2. systemd-journald persistence & compression
	b.Coverage.Attempted++
	journalRunning := c.hasProcess("systemd-journald")
	journalStorage := "auto"
	journalCompress := "yes"
	journalChecked := false
	if raw, err := c.Root.Read("etc/systemd/journald.conf"); err == nil {
		b.Coverage.Successful++
		journalChecked = true
		conf := parseKeyVal(string(raw))
		if v := conf["storage"]; v != "" {
			journalStorage = v
		}
		if v := conf["compress"]; v != "" {
			journalCompress = v
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
	}
	if names, _, err := c.Root.Names("etc/systemd/journald.conf.d", 32); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".conf") {
				continue
			}
			if raw, rerr := c.Root.Read("etc/systemd/journald.conf.d/" + n); rerr == nil {
				journalChecked = true
				conf := parseKeyVal(string(raw))
				if v := conf["storage"]; v != "" {
					journalStorage = v
				}
				if v := conf["compress"]; v != "" {
					journalCompress = v
				}
			}
		}
	}
	_, varLogJournalErr := c.stat("var/log/journal")
	persistent := journalStorage == "persistent" || (journalStorage == "auto" && varLogJournalErr == nil)
	journalPresent, journalUnknown, journalPerm := c.journaldPresence(journalRunning)
	switch {
	case journalPresent && (journalChecked || journalRunning):
		fact("log.journald_running", bool01(journalRunning), "/proc", domain.Observed)
		fact("log.journald_persistent", bool01(persistent), "/etc/systemd/journald.conf", domain.Observed)
		fact("log.journald_compress", bool01(journalCompress != "no" && journalCompress != "false" && journalCompress != "0"), "/etc/systemd/journald.conf", domain.Observed)
	case journalPresent:
		o := domain.Fact(c.HostID, "log.journald_persistent", "", "/etc/systemd/journald.conf", "logging", domain.Unknown, at)
		o.ReasonCode = domain.ReasonMissingEvidence
		b.Observations = append(b.Observations, o)
		fact("log.journald_running", bool01(journalRunning), "/proc", domain.Observed)
	case journalUnknown:
		o := domain.Fact(c.HostID, "log.journald_persistent", "", "/etc/systemd/journald.conf", "logging", domain.Unknown, at)
		if journalPerm {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
	default:
		o := domain.Fact(c.HostID, "log.journald_persistent", "not_applicable", "/etc/systemd/journald.conf", "logging", domain.NotApplicable, at)
		o.ReasonCode = domain.ReasonNotApplicable
		b.Observations = append(b.Observations, o)
	}

	// 3. Syslog & logrotate
	syslogRunning := c.hasProcess("rsyslogd", "syslog-ng", "syslogd")
	fact("log.syslog_running", bool01(syslogRunning), "/proc", domain.Observed)
	fact("log.any_logging_active", bool01(journalRunning || syslogRunning), "/proc", domain.Observed)

	_, lrErr := c.stat("etc/logrotate.conf")
	fact("log.logrotate_present", bool01(lrErr == nil), "/etc/logrotate.conf", domain.Observed)

	// 4. /var/log permissions (must not be world-writable)
	if fi, err := c.stat("var/log"); err == nil {
		mode := fi.Mode().Perm()
		fact("log.var_log_world_writable", bool01(mode&0o002 != 0), "/var/log", domain.Observed)
		fact("log.var_log_mode", "0"+strconv.FormatUint(uint64(mode), 8), "/var/log", domain.Observed)
	}

	// 5. Time synchronization (chrony, systemd-timesyncd, ntpd, openntpd)
	timesyncRunning := c.hasProcess("chronyd", "systemd-timesyncd", "ntpd", "openntpd")
	timesyncConfigured := false
	for _, p := range []string{"etc/chrony/chrony.conf", "etc/chrony.conf", "etc/systemd/timesyncd.conf", "etc/ntp.conf"} {
		if _, err := c.stat(p); err == nil {
			timesyncConfigured = true
			break
		}
	}
	fact("time.sync_running", bool01(timesyncRunning), "/proc", domain.Observed)
	fact("time.sync_configured", bool01(timesyncConfigured), "/etc", domain.Observed)
	c.emitChronyPresence(&b, at)
	c.emitJournaldPresence(&b, at)

	c.collectAuditNetlinkAndTelemetryExtensions(&b, at)

	return b
}

func (c Collector) emitChronyPresence(b *domain.Batch, at time.Time) {
	if c.hasProcess("chronyd") {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "time.chrony_present", "1", "process", "logging", domain.Observed, at))
		return
	}
	unknown := false
	perm := false
	present := false
	for _, p := range []string{"etc/chrony/chrony.conf", "etc/chrony.conf"} {
		if _, err := c.stat(p); err == nil {
			present = true
			break
		} else if errors.Is(err, os.ErrPermission) {
			unknown = true
			perm = true
		} else if !errors.Is(err, os.ErrNotExist) {
			unknown = true
		}
		if c.Root != nil {
			if _, err := c.Root.Read(p); err == nil {
				present = true
				break
			} else if errors.Is(err, os.ErrPermission) {
				unknown = true
				perm = true
			} else if !errors.Is(err, os.ErrNotExist) {
				unknown = true
			}
		}
	}
	switch {
	case present:
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "time.chrony_present", "1", "/etc/chrony", "logging", domain.Observed, at))
	case unknown:
		o := domain.Fact(c.HostID, "time.chrony_present", "", "/etc/chrony", "logging", domain.Unknown, at)
		if perm {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
	default:
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "time.chrony_present", "0", "/etc/chrony", "logging", domain.Observed, at))
	}
}

func (c Collector) emitJournaldPresence(b *domain.Batch, at time.Time) {
	present, unknown, perm := c.journaldPresence(c.hasProcess("systemd-journald"))
	switch {
	case present:
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "journald.present", "1", "/usr/lib/systemd/systemd-journald", "logging", domain.Observed, at))
	case unknown:
		o := domain.Fact(c.HostID, "journald.present", "", "/usr/lib/systemd/systemd-journald", "logging", domain.Unknown, at)
		if perm {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
	default:
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "journald.present", "0", "/usr/lib/systemd/systemd-journald", "logging", domain.Observed, at))
	}
}

func (c Collector) journaldPresence(running bool) (present, unknown, perm bool) {
	if running {
		return true, false, false
	}
	for _, p := range []string{"etc/systemd/journald.conf", "usr/lib/systemd/systemd-journald"} {
		if _, err := c.stat(p); err == nil {
			return true, false, false
		} else if errors.Is(err, os.ErrPermission) {
			unknown = true
			perm = true
			continue
		} else if errors.Is(err, os.ErrNotExist) {
			continue
		} else {
			unknown = true
		}
		if c.Root != nil {
			if _, err := c.Root.Read(p); err == nil {
				return true, false, false
			} else if errors.Is(err, os.ErrPermission) {
				unknown = true
				perm = true
			} else if strings.Contains(err.Error(), "input must be a regular file") {
				return true, false, false
			} else if !errors.Is(err, os.ErrNotExist) {
				unknown = true
			}
		}
	}
	return false, unknown, perm
}

func stripInlineComment(raw string, semi bool) string {
	inQuote := byte(0)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(raw) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if (c == '#' || (semi && c == ';')) && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return raw[:i]
		}
	}
	return raw
}

func parseKeyVal(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(stripInlineComment(line, true))
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
	}
	return out
}

func activeLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(stripInlineComment(line, false))
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
