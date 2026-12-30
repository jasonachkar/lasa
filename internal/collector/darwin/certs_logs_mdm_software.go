package darwin

import (
	"context"
	"errors"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
	"github.com/jasonachkar/lasa/internal/workstation"
)

// CertsLogsMDMSoftwareCollector collects macOS Domains 14 through 20
// (macos-certs, macos-logging, macos-mdm, macos-software, macos-browser,
// macos-workloads, macos-integrity), plus running processes (with portable
// Principal) and offline package inventory (Apple pkg receipts + Homebrew).
// It NEVER reads Keychain secrets, browser passwords/cookies/history, or user
// private credential contents.
type CertsLogsMDMSoftwareCollector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c CertsLogsMDMSoftwareCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-certs-logs-mdm-software",
		Version:  "1",
		Features: []string{"macos-certs", "macos-logging", "macos-mdm", "macos-software", "macos-browser", "macos-workloads", "macos-integrity", "processes", "packages"},
	}
}

func (c CertsLogsMDMSoftwareCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "darwin-certs-logs-mdm-software"
	b = collector.Begin(cid, "macOS certificates, audit/logging, MDM profiles, package inventory, browser policies, dev workloads, processes, and integrity")
	defer collector.Finish(&b)

	if c.Host == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	now := time.Now().UTC()
	hostID := c.HostID
	if hostID == "" {
		hostID = c.Host.HostID()
	}

	gaps := &gapHost{HostReader: c.Host}
	c.Host = gaps
	emit := func(o domain.Observation) {
		o = gaps.guard(o)
		b.Observations = append(b.Observations, o)
		recordCoverage(&b.Coverage, o)
	}

	// Collect processes via native KERN_PROC_ALL sysctl and populate domain.Process
	// with portable Principal AND required identity.euid provenance observation.
	procs, procTrunc, procErr := c.Host.Processes(MaxProcesses)
	procSet := map[string]bool{}
	if procErr == nil {
		for _, p := range procs {
			procSet[strings.ToLower(p.Comm)] = true
			pid := domain.Hash(hostID, "darwin-proc", strconv.Itoa(int(p.PID)), p.Comm, strconv.FormatInt(p.StartTime.UnixNano(), 10))
			stableID := domain.Hash(hostID, "darwin-proc-stable", p.Comm, strconv.FormatUint(uint64(p.UID), 10))
			exe := p.Executable
			if exe == "" {
				exe = p.Comm
			}
			var startUnix uint64
			if ts := p.StartTime.Unix(); ts > 0 {
				startUnix = uint64(ts)
			}
			dp := domain.Process{
				ID:         pid,
				StableID:   stableID,
				PID:        int(p.PID),
				PPID:       int(p.PPID),
				StartTime:  startUnix,
				Name:       p.Comm,
				Executable: exe,
				Identity: domain.Credentials{
					UID: [4]uint32{p.UID, p.UID, p.UID, p.UID},
					GID: [4]uint32{p.GID, p.GID, p.GID, p.GID},
				},
				Principal: &domain.Principal{
					Scheme: "darwin_uid",
					ID:     strconv.FormatUint(uint64(p.UID), 10),
				},
			}
			b.Processes = append(b.Processes, dp)
			// Provenance observations required by internal/graph.Build for RUNS_AS and LISTENS_ON edges.
			b.Observations = append(b.Observations,
				obsObserved(dp.ID, "identity.euid", strconv.FormatUint(uint64(p.UID), 10), "sysctl:kern.proc.all", cid, now),
				obsObserved(dp.ID, "process.identity", dp.Name, "sysctl:kern.proc.all", cid, now),
			)
		}
		if procTrunc {
			b.Coverage.Skipped++
		}
	}

	c.collectCerts(hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectLogging(&b, hostID, cid, now, procSet, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectMDM(hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectSoftware(&b, hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectBrowsers(hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectWorkloads(&b, hostID, cid, now, procSet, procErr == nil && !procTrunc, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectIntegrity(hostID, cid, now, procs, procErr == nil && !procTrunc, procSet, emit)
	return b
}

func (c CertsLogsMDMSoftwareCollector) collectCerts(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// Public X.509 trust settings only (never Keychain secrets/private keys).
	if ni, ok := nativeInspector(c.Host); ok {
		if ts, terr := ni.TrustStoreAudit(); terr == nil {
			const src = "security:trust-settings"
			emit(obsInt(hostID, "macos.certs.unexpected_custom_roots_count", ts.UnexpectedCustomRoots, src, cid, now))
			emit(obsInt(hostID, "macos.certs.expired_trusted_count", ts.ExpiredTrusted, src, cid, now))
			emit(obsInt(hostID, "macos.certs.weak_sig_alg_count", ts.WeakSigAlg, src, cid, now))
			emit(obsInt(hostID, "macos.certs.weak_key_size_count", ts.WeakKeySize, src, cid, now))
			emit(obsInt(hostID, "macos.certs.unmanaged_mitm_roots_count", ts.UnmanagedMITMRoots, src, cid, now))
			emit(obsInt(hostID, "macos.certs.codesign_trust_override_count", ts.CodeSignTrustOverrides, src, cid, now))
		} else {
			for _, k := range []string{
				"macos.certs.unexpected_custom_roots_count",
				"macos.certs.expired_trusted_count",
				"macos.certs.weak_sig_alg_count",
				"macos.certs.weak_key_size_count",
				"macos.certs.unmanaged_mitm_roots_count",
				"macos.certs.codesign_trust_override_count",
			} {
				emit(obsUnknown(hostID, k, "keychain:trust-settings", cid, "Keychain trust store inspection failed via Security framework APIs", terr, now))
			}
		}
	} else {
		for _, k := range []string{
			"macos.certs.unexpected_custom_roots_count",
			"macos.certs.expired_trusted_count",
			"macos.certs.weak_sig_alg_count",
			"macos.certs.weak_key_size_count",
			"macos.certs.unmanaged_mitm_roots_count",
			"macos.certs.codesign_trust_override_count",
		} {
			emit(obsUnknown(hostID, k, "keychain:trust-settings", cid, "Keychain trust store inspection is restricted by privacy policy and requires Security framework APIs", nil, now))
		}
	}

	resetGaps(c.Host)
	// System.keychain permissions: respect HostReader privacy blocklist (never bypass!).
	if st, err := c.Host.Stat("/Library/Keychains/System.keychain"); err == nil {
		valid := st.UID == 0 && (st.Mode&0o022) == 0
		emit(obsBool(hostID, "macos.certs.system_keychain_perm_valid", valid, "/Library/Keychains/System.keychain", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.certs.system_keychain_perm_valid", "/Library/Keychains/System.keychain", cid, "Keychain path protected by privacy blocklist or permissions", err, now))
	}
	emit(obsUnknown(hostID, "macos.certs.user_keychain_perm_issues", "~/Library/Keychains", cid, "user Keychain directory protected by privacy blocklist", darwinplat.ErrPrivacyBlocked, now))

	resetGaps(c.Host)
	// Check /Applications Info.plist for global ATS bypass (NSAllowsArbitraryLoads) bounded.
	if entries, _, err := c.Host.ReadDir("/Applications", MaxAppBundles); err == nil {
		atsBypass := 0
		for _, name := range entries {
			if !strings.HasSuffix(name, ".app") || strings.HasPrefix(name, ".") {
				continue
			}
			if dict, perr := c.Host.ReadPlist(path.Join("/Applications", name, "Contents", "Info.plist")); perr == nil {
				if ats, ok := darwinplat.PlistDict(dict, "NSAppTransportSecurity"); ok {
					if v, ok := plistBoolAny(ats, "NSAllowsArbitraryLoads"); ok && v {
						atsBypass++
					}
				}
			}
		}
		emit(obsInt(hostID, "macos.certs.ats_global_bypass_count", atsBypass, "/Applications", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.certs.ats_global_bypass_count", "/Applications", cid, "/Applications unreadable for ATS inspection", err, now))
	}

	resetGaps(c.Host)
	// SmartCard enforcement policy.
	scDict, scSrc, scErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.security.smartcard.plist",
		"/Library/Preferences/com.apple.security.smartcard.plist",
	)
	if v, ok := plistBoolAny(scDict, "enforceSmartCard"); ok {
		emit(obsBool(hostID, "macos.certs.smartcard.enforced", v, scSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.security.smartcard", "enforceSmartCard"); ok {
		emit(obsBool(hostID, "macos.certs.smartcard.enforced", v, "cfprefs:com.apple.security.smartcard", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.certs.smartcard.enforced", scSrc, cid, "enforceSmartCard policy not observed", scErr, now))
	}
}

func (c CertsLogsMDMSoftwareCollector) collectLogging(b *domain.Batch, hostID, cid string, now time.Time, procSet map[string]bool, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// Unified logging preferences.
	ulDict, ulSrc, ulErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.system.logging.plist",
		"/Library/Preferences/Logging/com.apple.system.logging.plist",
	)
	if ulDict != nil {
		if priv, ok := plistBoolAny(ulDict, "Enable-Private-Data"); ok {
			emit(obsBool(hostID, "macos.logging.unified.private_data_redacted", !priv, ulSrc, cid, now))
		} else if priv, ok := readPrefBool(c.Host, "com.apple.system.logging", "Enable-Private-Data"); ok {
			emit(obsBool(hostID, "macos.logging.unified.private_data_redacted", !priv, "cfprefs:com.apple.system.logging", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.logging.unified.private_data_redacted", ulSrc, cid, "Enable-Private-Data key not present in logging plist", nil, now))
		}
		if _, hasPersist := ulDict["System"]; hasPersist {
			emit(obsBool(hostID, "macos.logging.unified.persistence_configured", true, ulSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.logging.unified.persistence_configured", ulSrc, cid, "unified logging persistence policy not explicitly configured", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.logging.unified.private_data_redacted", ulSrc, cid, "unified logging plist not present", ulErr, now))
		emit(obsUnknown(hostID, "macos.logging.unified.persistence_configured", ulSrc, cid, "unified logging plist not present", ulErr, now))
	}

	resetGaps(c.Host)
	// OpenBSM auditd support & /etc/security/audit_control.
	auditdPlist := "/System/Library/LaunchDaemons/com.apple.auditd.plist"
	auditSupported := false
	if _, err := c.Host.Stat(auditdPlist); err == nil {
		auditSupported = true
	} else if _, err := c.Host.Stat("/etc/security/audit_control"); err == nil {
		auditSupported = true
	}
	emit(obsBool(hostID, "macos.logging.auditd.supported", auditSupported, auditdPlist, cid, now))

	if !auditSupported {
		for _, k := range []string{
			"macos.logging.auditd.enabled",
			"macos.logging.audit_control.flags_auth_enabled",
			"macos.logging.audit_control.flags_admin_file_enabled",
			"macos.logging.audit_control.retention_compliant",
			"macos.logging.audit_control.minfree_pct",
			"macos.logging.audit_control.perm_valid",
			"macos.logging.audit_files.perm_issues",
		} {
			emit(obsNA(hostID, k, "auditd_not_supported", auditdPlist, cid, now))
		}
	} else {
		if len(procSet) > 0 {
			emit(obsBool(hostID, "macos.logging.auditd.enabled", procSet["auditd"], "sysctl:kern.proc.all", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.logging.auditd.enabled", "sysctl:kern.proc.all", cid, "process list unavailable to check auditd", nil, now))
		}

		if st, err := c.Host.Stat("/etc/security/audit_control"); err == nil {
			df := toDomainFile(hostID, "service_config", st)
			b.Files = append(b.Files, df)
			b.Observations = append(b.Observations, fileMetadataObs(df, cid, now))
			valid := st.UID == 0 && (st.Mode&0o037) == 0
			emit(obsBool(hostID, "macos.logging.audit_control.perm_valid", valid, "/etc/security/audit_control", cid, now))

			if raw, rerr := c.Host.ReadFile("/etc/security/audit_control", MaxConfigBytes); rerr == nil {
				authFlags, adminFlags, retentionOK, minfree, minfreeOK := parseAuditControl(string(raw))
				emit(obsBool(hostID, "macos.logging.audit_control.flags_auth_enabled", authFlags, "/etc/security/audit_control", cid, now))
				emit(obsBool(hostID, "macos.logging.audit_control.flags_admin_file_enabled", adminFlags, "/etc/security/audit_control", cid, now))
				emit(obsBool(hostID, "macos.logging.audit_control.retention_compliant", retentionOK, "/etc/security/audit_control", cid, now))
				if minfreeOK {
					emit(obsInt(hostID, "macos.logging.audit_control.minfree_pct", minfree, "/etc/security/audit_control", cid, now))
				} else {
					emit(obsUnknown(hostID, "macos.logging.audit_control.minfree_pct", "/etc/security/audit_control", cid, "minfree directive missing in audit_control", nil, now))
				}
			} else {
				for _, k := range []string{
					"macos.logging.audit_control.flags_auth_enabled",
					"macos.logging.audit_control.flags_admin_file_enabled",
					"macos.logging.audit_control.retention_compliant",
					"macos.logging.audit_control.minfree_pct",
				} {
					emit(obsUnknown(hostID, k, "/etc/security/audit_control", cid, "/etc/security/audit_control unreadable without elevated privileges", rerr, now))
				}
			}
		} else if errors.Is(err, os.ErrNotExist) && !procSet["auditd"] {
			// On macOS 14+ (Sonoma/Sequoia/Tahoe), OpenBSM auditd is deprecated and
			// /etc/security/audit_control is absent by default until explicitly enabled.
			for _, k := range []string{
				"macos.logging.audit_control.perm_valid",
				"macos.logging.audit_control.flags_auth_enabled",
				"macos.logging.audit_control.flags_admin_file_enabled",
				"macos.logging.audit_control.retention_compliant",
				"macos.logging.audit_control.minfree_pct",
			} {
				emit(obsNA(hostID, k, "auditd_not_configured", "/etc/security/audit_control", cid, now))
			}
		} else {
			for _, k := range []string{
				"macos.logging.audit_control.perm_valid",
				"macos.logging.audit_control.flags_auth_enabled",
				"macos.logging.audit_control.flags_admin_file_enabled",
				"macos.logging.audit_control.retention_compliant",
				"macos.logging.audit_control.minfree_pct",
			} {
				emit(obsUnknown(hostID, k, "/etc/security/audit_control", cid, "/etc/security/audit_control unreadable", err, now))
			}
		}

		if entries, _, err := c.Host.ReadDir("/var/audit", 256); err == nil {
			issues := 0
			for _, name := range entries {
				if strings.HasPrefix(name, ".") {
					continue
				}
				if st, serr := c.Host.Stat(path.Join("/var/audit", name)); serr == nil {
					if st.UID != 0 || (st.Mode&0o037) != 0 {
						issues++
					}
				}
			}
			emit(obsInt(hostID, "macos.logging.audit_files.perm_issues", issues, "/var/audit", cid, now))
		} else if !procSet["auditd"] && errors.Is(err, os.ErrNotExist) {
			emit(obsNA(hostID, "macos.logging.audit_files.perm_issues", "auditd_not_configured", "/var/audit", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.logging.audit_files.perm_issues", "/var/audit", cid, "/var/audit unreadable without root privileges", err, now))
		}
	}

	resetGaps(c.Host)
	// /var/log/system.log & /var/log/install.log permissions.
	sysLogIssues := 0
	sysLogChecked := 0
	for _, lp := range []string{"/var/log/system.log", "/var/log/install.log"} {
		if st, err := c.Host.Stat(lp); err == nil {
			sysLogChecked++
			if st.UID != 0 || (st.Mode&0o022) != 0 {
				sysLogIssues++
			}
		}
	}
	if sysLogChecked > 0 {
		emit(obsInt(hostID, "macos.logging.system_logs.perm_issues", sysLogIssues, "/var/log/system.log", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.system_logs.perm_issues", "/var/log/system.log", cid, "system log files unavailable", nil, now))
	}

	resetGaps(c.Host)
	// Crash reports (/Library/Logs/DiagnosticReports).
	if st, err := c.Host.Stat("/Library/Logs/DiagnosticReports"); err == nil {
		issues := 0
		if (st.Mode & 0o002) != 0 {
			issues++
		}
		emit(obsInt(hostID, "macos.logging.crash_reports.exposure_issues", issues, "/Library/Logs/DiagnosticReports", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.crash_reports.exposure_issues", "/Library/Logs/DiagnosticReports", cid, "DiagnosticReports directory unavailable", err, now))
	}

	resetGaps(c.Host)
	// Time synchronization (timed / timezone.auto / ntp.conf).
	timedDict, timedSrc, timedErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.timed.plist",
		"/Library/Preferences/com.apple.timed.plist",
	)
	if v, ok := plistBoolAny(timedDict, "TMAutomaticTimeOnlyEnabled"); ok {
		emit(obsBool(hostID, "macos.logging.ntp.enabled", v, timedSrc, cid, now))
	} else if raw, err := c.Host.ReadFile("/etc/ntp.conf", MaxConfigBytes); err == nil {
		hasServer := false
		for _, line := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "server ") || strings.HasPrefix(l, "pool ") {
				hasServer = true
				break
			}
		}
		emit(obsBool(hostID, "macos.logging.ntp.enabled", hasServer, "/etc/ntp.conf", cid, now))
	} else if procSet["timed"] {
		emit(obsBool(hostID, "macos.logging.ntp.enabled", true, "sysctl:kern.proc.all(timed)", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.ntp.enabled", timedSrc, cid, "NTP/timed configuration not observed", timedErr, now))
	}
}

// mdmEnrollment reports the managed preference files and whether this Mac is
// managed. A non-nil error means absence of management could not be shown.
func mdmEnrollment(host darwinplat.HostReader) (map[string]bool, bool, error) {
	entries, truncated, err := host.ReadDir("/Library/Managed Preferences", 256)
	managedPlists := map[string]bool{}
	for _, name := range entries {
		if strings.HasSuffix(name, ".plist") && !strings.HasPrefix(name, ".") {
			managedPlists[name] = true
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	} else if err == nil && truncated {
		err = errEnumerationLimit
	}

	enrolled := len(managedPlists) > 0
	_, serr := host.Stat("/var/db/ConfigurationProfiles/Settings/.cloudConfigHasActivationRecord")
	if serr == nil {
		enrolled = true
	} else if !errors.Is(serr, os.ErrNotExist) && err == nil {
		err = serr
	}
	return managedPlists, enrolled, err
}

func (c CertsLogsMDMSoftwareCollector) collectMDM(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	managedPlists, enrolled, err := mdmEnrollment(c.Host)

	if err == nil || enrolled {
		emit(obsBool(hostID, "macos.mdm.enrolled", enrolled, "/Library/Managed Preferences", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.mdm.enrolled", "/Library/Managed Preferences", cid, "MDM enrollment could not be determined", err, now))
		return
	}

	if !enrolled {
		for _, k := range []string{
			"macos.mdm.user_approved_or_supervised",
			"macos.mdm.policy.password_managed",
			"macos.mdm.policy.filevault_managed",
			"macos.mdm.policy.firewall_managed",
			"macos.mdm.policy.gatekeeper_managed",
			"macos.mdm.policy.update_deferral_days",
			"macos.mdm.profile_non_removable",
			"macos.mdm.unmanaged_profile_drift_count",
		} {
			emit(obsNA(hostID, k, "mdm_not_enrolled", "/Library/Managed Preferences", cid, now))
		}
		emit(obsUnknown(hostID, "macos.mdm.unsigned_profiles_count", "/var/db/ConfigurationProfiles", cid, "profile signature verification requires privileged ConfigurationProfiles inspection", nil, now))
		return
	}

	emit(obsBool(hostID, "macos.mdm.policy.password_managed", managedPlists["com.apple.mobiledevice.passwordpolicy.plist"], "/Library/Managed Preferences", cid, now))
	emit(obsBool(hostID, "macos.mdm.policy.filevault_managed", managedPlists["com.apple.MCX.FileVault2.plist"], "/Library/Managed Preferences", cid, now))
	emit(obsBool(hostID, "macos.mdm.policy.firewall_managed", managedPlists["com.apple.alf.plist"], "/Library/Managed Preferences", cid, now))
	emit(obsBool(hostID, "macos.mdm.policy.gatekeeper_managed", managedPlists["com.apple.systempolicy.control.plist"], "/Library/Managed Preferences", cid, now))

	if aaDict, aerr := c.Host.ReadPlist("/Library/Managed Preferences/com.apple.applicationaccess.plist"); aerr == nil {
		if days, ok := darwinplat.PlistInt(aaDict, "enforcedSoftwareUpdateDelay"); ok {
			emit(obsInt(hostID, "macos.mdm.policy.update_deferral_days", int(days), "/Library/Managed Preferences/com.apple.applicationaccess.plist", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.mdm.policy.update_deferral_days", "/Library/Managed Preferences/com.apple.applicationaccess.plist", cid, "enforcedSoftwareUpdateDelay key not present", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.mdm.policy.update_deferral_days", "/Library/Managed Preferences/com.apple.applicationaccess.plist", cid, "applicationaccess managed plist unreadable", aerr, now))
	}

	for _, k := range []string{
		"macos.mdm.user_approved_or_supervised",
		"macos.mdm.unsigned_profiles_count",
		"macos.mdm.unmanaged_profile_drift_count",
		"macos.mdm.profile_non_removable",
	} {
		emit(obsUnknown(hostID, k, "/var/db/ConfigurationProfiles", cid, "MDM supervision and profile signature verification require privileged profiles metadata", nil, now))
	}
}

func (c CertsLogsMDMSoftwareCollector) collectSoftware(b *domain.Batch, hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// 1. Package inventory: Apple pkg receipts (/var/db/receipts/*.plist).
	receiptIssues := 0
	receiptDirOK := false
	if entries, _, err := c.Host.ReadDir("/var/db/receipts", MaxReceipts); err == nil {
		receiptDirOK = true
		for _, name := range entries {
			if !strings.HasSuffix(name, ".plist") || strings.HasPrefix(name, ".") {
				continue
			}
			rp := path.Join("/var/db/receipts", name)
			dict, perr := c.Host.ReadPlist(rp)
			if perr != nil {
				receiptIssues++
				continue
			}
			pkgID, _ := darwinplat.PlistString(dict, "PackageIdentifier")
			pkgVer, _ := darwinplat.PlistString(dict, "PackageVersion")
			if pkgID == "" {
				pkgID = strings.TrimSuffix(name, ".plist")
			}
			b.Packages = append(b.Packages, domain.Package{
				Name:    pkgID,
				Version: pkgVer,
				Distro:  "macos",
				Manager: "pkgutil",
				Origin:  rp,
				State:   "installed",
			})
		}
	}
	if receiptDirOK {
		emit(obsInt(hostID, "macos.software.receipt_integrity_issues", receiptIssues, "/var/db/receipts", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.software.receipt_integrity_issues", "/var/db/receipts", cid, "/var/db/receipts unreadable", nil, now))
	}

	resetGaps(c.Host)
	// 2. Homebrew inventory (/opt/homebrew/Cellar, /usr/local/Cellar, Caskroom).
	brewInstalled := false
	brewPrefix := ""
	eolCount := 0
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		cellar := path.Join(prefix, "Cellar")
		pkgs, _, err := c.Host.ReadDir(cellar, MaxHomebrewPkgs)
		if err != nil {
			continue
		}
		brewInstalled = true
		if brewPrefix == "" {
			brewPrefix = prefix
		}
		for _, pkgName := range pkgs {
			if strings.HasPrefix(pkgName, ".") {
				continue
			}
			if isEOLHomebrewFormula(pkgName) {
				eolCount++
			}
			ver := ""
			if vers, _, verr := c.Host.ReadDir(path.Join(cellar, pkgName), 16); verr == nil && len(vers) > 0 {
				// Pick lexicographically latest installed version folder.
				ver = vers[len(vers)-1]
			}
			b.Packages = append(b.Packages, domain.Package{
				Name:    pkgName,
				Version: ver,
				Distro:  "macos",
				Manager: "homebrew",
				Origin:  path.Join(cellar, pkgName),
				State:   "installed",
			})
		}
		caskroom := path.Join(prefix, "Caskroom")
		if casks, _, cerr := c.Host.ReadDir(caskroom, MaxHomebrewPkgs); cerr == nil {
			for _, caskName := range casks {
				if strings.HasPrefix(caskName, ".") {
					continue
				}
				ver := ""
				if vers, _, verr := c.Host.ReadDir(path.Join(caskroom, caskName), 16); verr == nil {
					for _, v := range vers {
						if !strings.HasPrefix(v, ".") {
							ver = v
						}
					}
				}
				b.Packages = append(b.Packages, domain.Package{
					Name:    caskName,
					Version: ver,
					Distro:  "macos",
					Manager: "homebrew-cask",
					Origin:  path.Join(caskroom, caskName),
					State:   "installed",
				})
			}
		}
	}

	// Record pkg.count observation so graph.Build & graph/darwin.go can connect
	// package -> verifiedAgainst -> vulnerability with valid provenance!
	b.Observations = append(b.Observations, obsInt(hostID, "pkg.count", len(b.Packages), "darwin:inventory", cid, now))

	emit(obsBool(hostID, "macos.software.homebrew.installed", brewInstalled, "/opt/homebrew/Cellar", cid, now))
	emit(obsInt(hostID, "macos.software.eol_runtimes_count", eolCount, "homebrew:cellar", cid, now))

	if brewInstalled {
		// Check untrusted Homebrew taps.
		tapsDir := path.Join(brewPrefix, "Library", "Taps")
		if brewPrefix == "/usr/local" {
			tapsDir = "/usr/local/Homebrew/Library/Taps"
		}
		if orgs, _, err := c.Host.ReadDir(tapsDir, 128); err == nil {
			untrusted := 0
			for _, org := range orgs {
				if strings.HasPrefix(org, ".") || strings.EqualFold(org, "homebrew") {
					continue
				}
				untrusted++
			}
			emit(obsInt(hostID, "macos.software.homebrew.untrusted_taps_count", untrusted, tapsDir, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.software.homebrew.untrusted_taps_count", tapsDir, cid, "Homebrew Taps directory unreadable", err, now))
		}
		// Inspect Homebrew analytics & auto-update configuration from git config and environment.
		// Only read process environment variables on live hosts so MemoryHost fixtures,
		// including collector wrappers, are never polluted by ambient CI runner env vars
		// (e.g., HOMEBREW_NO_AUTO_UPDATE=1).
		fixture := memoryFixtureHost(c.Host)
		brewGitCfgPath := path.Join(brewPrefix, ".git", "config")
		if brewPrefix == "/usr/local" {
			brewGitCfgPath = "/usr/local/Homebrew/.git/config"
		}
		brewGitRaw, brewGitErr := c.Host.ReadFile(brewGitCfgPath, MaxConfigBytes)
		analyticsDisabled, analyticsKnown := parseHomebrewAnalytics(string(brewGitRaw), brewGitErr == nil, !fixture)
		if analyticsKnown {
			emit(obsBool(hostID, "macos.software.homebrew.analytics_disabled", analyticsDisabled, brewGitCfgPath, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.software.homebrew.analytics_disabled", brewGitCfgPath, cid, "Homebrew analytics setting not observable", brewGitErr, now))
		}
		if !fixture && os.Getenv("HOMEBREW_NO_AUTO_UPDATE") != "" {
			emit(obsBool(hostID, "macos.software.homebrew.autoupdate_enabled", false, "env:HOMEBREW_NO_AUTO_UPDATE", cid, now))
		} else if brewGitErr == nil {
			// Homebrew enables auto-update by default unless HOMEBREW_NO_AUTO_UPDATE is set.
			emit(obsBool(hostID, "macos.software.homebrew.autoupdate_enabled", true, brewGitCfgPath, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.software.homebrew.autoupdate_enabled", brewGitCfgPath, cid, "Homebrew auto-update configuration not determinable", brewGitErr, now))
		}
		emit(obsUnknown(hostID, "macos.software.homebrew.vulnerable_pkg_count", "vuln-db", cid, "Homebrew vulnerability matching requires populated offline advisory database", nil, now))
	} else {
		emit(obsNA(hostID, "macos.software.homebrew.analytics_disabled", "homebrew_not_installed", "/opt/homebrew/Cellar", cid, now))
		emit(obsNA(hostID, "macos.software.homebrew.autoupdate_enabled", "homebrew_not_installed", "/opt/homebrew/Cellar", cid, now))
		emit(obsNA(hostID, "macos.software.homebrew.untrusted_taps_count", "homebrew_not_installed", "/opt/homebrew/Cellar", cid, now))
		emit(obsNA(hostID, "macos.software.homebrew.vulnerable_pkg_count", "homebrew_not_installed", "/opt/homebrew/Cellar", cid, now))
	}

	// Read /Library/Preferences/com.apple.SoftwareUpdate.plist RecommendedUpdates for offline
	resetGaps(c.Host)
	// pending macOS security updates, Safari updates, and Xcode CLT updates.
	suDict, suSrc, _ := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.SoftwareUpdate.plist",
		"/Library/Preferences/com.apple.SoftwareUpdate.plist",
	)
	suScanKnown := false
	pendingSecUpdates := 0
	xcodePending := false
	safariPending := false
	if suDict != nil {
		_, hasFull := suDict["LastFullSuccessfulDate"]
		_, hasMSU := suDict["LastSuccessfulMSUScanDate"]
		_, hasRec := suDict["RecommendedUpdates"]
		if hasFull || hasMSU || hasRec {
			suScanKnown = true
			if recs, ok := suDict["RecommendedUpdates"].([]any); ok {
				for _, item := range recs {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					name, _ := darwinplat.PlistString(m, "Display Name")
					ident, _ := darwinplat.PlistString(m, "Identifier")
					combined := strings.ToLower(name + " " + ident)
					switch {
					case strings.Contains(combined, "command line tools") || strings.Contains(combined, "xcode"):
						xcodePending = true
					case strings.Contains(combined, "safari"):
						safariPending = true
						pendingSecUpdates++
					case strings.Contains(combined, "macos") || strings.Contains(combined, "security") || strings.Contains(combined, "xprotect"):
						pendingSecUpdates++
					}
				}
			}
			if autoKeys, ok := suDict["AutoInstallProductKeys"].([]any); ok {
				for _, k := range autoKeys {
					if s, ok := k.(string); ok && strings.HasPrefix(s, "MSU_UPDATE_") {
						pendingSecUpdates++
					}
				}
			}
		}
	}

	resetGaps(c.Host)
	// Xcode Command Line Tools.
	_, cltErr := c.Host.Stat("/Library/Developer/CommandLineTools")
	cltInstalled := cltErr == nil
	emit(obsBool(hostID, "macos.software.xcode_clt.installed", cltInstalled, "/Library/Developer/CommandLineTools", cid, now))
	if cltInstalled {
		if suScanKnown {
			emit(obsBool(hostID, "macos.software.xcode_clt.up_to_date", !xcodePending, suSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.software.xcode_clt.up_to_date", "/Library/Developer/CommandLineTools", cid, "offline Xcode CLT freshness requires SoftwareUpdate scan catalog", nil, now))
		}
	} else {
		emit(obsNA(hostID, "macos.software.xcode_clt.up_to_date", "xcode_clt_not_installed", "/Library/Developer/CommandLineTools", cid, now))
	}

	resetGaps(c.Host)
	// Alternative package managers (MacPorts / Nix).
	_, mpErr := c.Host.Stat("/opt/local")
	_, nixErr := c.Host.Stat("/nix")
	altInstalled := mpErr == nil || nixErr == nil
	emit(obsBool(hostID, "macos.software.alt_pkgmgr.installed", altInstalled, "/opt/local", cid, now))
	if altInstalled {
		emit(obsUnknown(hostID, "macos.software.alt_pkgmgr.vulnerable_count", "/opt/local", cid, "MacPorts/Nix vulnerability status requires offline advisory catalog", nil, now))
	} else {
		emit(obsNA(hostID, "macos.software.alt_pkgmgr.vulnerable_count", "alt_pkgmgr_not_installed", "/opt/local", cid, now))
	}

	if suScanKnown {
		emit(obsBool(hostID, "macos.software.safari.up_to_date", !safariPending, suSrc, cid, now))
		emit(obsInt(hostID, "macos.software.pending_security_updates_count", pendingSecUpdates, suSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.software.safari.up_to_date", "softwareupdate:offline", cid, "offline Safari update status requires local SoftwareUpdate catalog", nil, now))
		emit(obsUnknown(hostID, "macos.software.pending_security_updates_count", "softwareupdate:offline", cid, "offline pending update status requires local SoftwareUpdate catalog", nil, now))
	}

	// Offline Apple CVE counts are populated by VulnerabilityCollector (darwin-vulnerability)
	// when the offline Apple advisory DB is present; keep honest fallback here only if not overridden.
	for _, k := range []string{
		"macos.software.apple_cve.critical_count",
		"macos.software.apple_cve.high_count",
	} {
		emit(obsUnknown(hostID, k, "softwareupdate:offline", cid, "offline Apple CVE status requires local advisory feed (run 'lasa db update --platform macos')", nil, now))
	}
}

func (c CertsLogsMDMSoftwareCollector) collectBrowsers(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// Safari managed/user preferences (NEVER reading history/bookmarks/cookies!).
	safDict, safSrc, safErr := readPlistHierarchy(c.Host, "com.apple.Safari")
	if v, ok := plistBoolAny(safDict, "AutoOpenSafeDownloads"); ok {
		emit(obsBool(hostID, "macos.browser.safari.auto_open_safe_files", v, safSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.Safari", "AutoOpenSafeDownloads"); ok {
		emit(obsBool(hostID, "macos.browser.safari.auto_open_safe_files", v, "cfprefs:com.apple.Safari", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.safari.auto_open_safe_files", safSrc, cid, "Safari AutoOpenSafeDownloads preference not observed", safErr, now))
	}
	if v, ok := plistBoolAny(safDict, "WarnAboutFraudulentWebsites"); ok {
		emit(obsBool(hostID, "macos.browser.safari.fraudulent_warning_enabled", v, safSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.Safari", "WarnAboutFraudulentWebsites"); ok {
		emit(obsBool(hostID, "macos.browser.safari.fraudulent_warning_enabled", v, "cfprefs:com.apple.Safari", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.safari.fraudulent_warning_enabled", safSrc, cid, "Safari fraudulent website warning preference not observed", safErr, now))
	}
	if v, ok := plistBoolAny(safDict, "WebKitJavaScriptCanOpenWindowsAutomatically"); ok {
		emit(obsBool(hostID, "macos.browser.safari.block_popups", !v, safSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.Safari", "WebKitJavaScriptCanOpenWindowsAutomatically"); ok {
		emit(obsBool(hostID, "macos.browser.safari.block_popups", !v, "cfprefs:com.apple.Safari", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.safari.block_popups", safSrc, cid, "Safari pop-up blocking preference not observed", safErr, now))
	}
	if v, ok := plistBoolAny(safDict, "SendDoNotTrackHTTPHeader"); ok {
		emit(obsBool(hostID, "macos.browser.safari.prevent_cross_site_tracking", v, safSrc, cid, now))
	} else if pol, ok := darwinplat.PlistInt(safDict, "BlockStoragePolicy"); ok {
		emit(obsBool(hostID, "macos.browser.safari.prevent_cross_site_tracking", pol >= 2, safSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.safari.prevent_cross_site_tracking", safSrc, cid, "Safari cross-site tracking prevention preference not observed", safErr, now))
	}
	if v, ok := plistBoolAny(safDict, "ShowFullURLInSmartSearchField"); ok {
		emit(obsBool(hostID, "macos.browser.safari.show_full_url", v, safSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.Safari", "ShowFullURLInSmartSearchField"); ok {
		emit(obsBool(hostID, "macos.browser.safari.show_full_url", v, "cfprefs:com.apple.Safari", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.safari.show_full_url", safSrc, cid, "Safari ShowFullURLInSmartSearchField preference not observed", safErr, now))
	}

	resetGaps(c.Host)
	// Third-party browsers (Chrome, Firefox, Edge, Brave).
	chromeInstalled := pathExists(c.Host, "/Applications/Google Chrome.app")
	firefoxInstalled := pathExists(c.Host, "/Applications/Firefox.app")
	edgeInstalled := pathExists(c.Host, "/Applications/Microsoft Edge.app")
	thirdParty := chromeInstalled || firefoxInstalled || edgeInstalled || pathExists(c.Host, "/Applications/Brave Browser.app")
	emit(obsBool(hostID, "macos.browser.third_party.installed", thirdParty, "/Applications", cid, now))

	chromeDict, chromeSrc, _ := readPlistHierarchy(c.Host, "com.google.Chrome")
	if !thirdParty {
		emit(obsNA(hostID, "macos.browser.third_party.security_policy_compliant", "no_third_party_browser", "/Applications", cid, now))
	} else if chromeDict != nil {
		sb, sbOK := darwinplat.PlistInt(chromeDict, "SafeBrowsingProtectionLevel")
		if sbOK {
			emit(obsBool(hostID, "macos.browser.third_party.security_policy_compliant", sb >= 1, chromeSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.browser.third_party.security_policy_compliant", chromeSrc, cid, "SafeBrowsingProtectionLevel not set in Chrome policy", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.browser.third_party.security_policy_compliant", "/Library/Managed Preferences/com.google.Chrome.plist", cid, "third-party browser managed security policies not observed", nil, now))
	}

	resetGaps(c.Host)
	// Browser extensions & password autofill policies.
	if chromeDict != nil {
		if _, hasBlock := chromeDict["ExtensionInstallBlocklist"]; hasBlock {
			emit(obsBool(hostID, "macos.browser.extensions.policy_restricted", true, chromeSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.browser.extensions.policy_restricted", chromeSrc, cid, "browser extension restriction policy not observed", nil, now))
		}
		if pm, ok := plistBoolAny(chromeDict, "PasswordManagerEnabled"); ok {
			emit(obsBool(hostID, "macos.browser.password_autofill_restricted", !pm, chromeSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.browser.password_autofill_restricted", chromeSrc, cid, "browser password autofill restriction policy not observed", nil, now))
		}
	} else if af, ok := plistBoolAny(safDict, "AutoFillPasswords"); ok {
		emit(obsUnknown(hostID, "macos.browser.extensions.policy_restricted", safSrc, cid, "browser extension restriction policy not observed", nil, now))
		emit(obsBool(hostID, "macos.browser.password_autofill_restricted", !af, safSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.extensions.policy_restricted", safSrc, cid, "browser extension policy not observed", nil, now))
		emit(obsUnknown(hostID, "macos.browser.password_autofill_restricted", safSrc, cid, "browser password autofill policy not observed", nil, now))
	}

	resetGaps(c.Host)
	// Download quarantine preservation & Mail remote content blocking (prefs only, never reading Mail!).
	lsDict, lsSrc, lsErr := readPlistHierarchy(c.Host, "com.apple.LaunchServices")
	if qv, ok := plistBoolAny(lsDict, "LSQuarantine"); ok {
		emit(obsBool(hostID, "macos.browser.quarantine_preserved", qv, lsSrc, cid, now))
	} else if qv, ok := readPrefBool(c.Host, "com.apple.LaunchServices", "LSQuarantine"); ok {
		emit(obsBool(hostID, "macos.browser.quarantine_preserved", qv, "cfprefs:com.apple.LaunchServices", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.quarantine_preserved", lsSrc, cid, "browser download quarantine policy not explicitly observed", lsErr, now))
	}

	mailDict, mailSrc, mailErr := readPlistHierarchy(c.Host, "com.apple.mail-shared")
	if v, ok := plistBoolAny(mailDict, "DisableURLLoading"); ok {
		emit(obsBool(hostID, "macos.browser.mail.remote_content_blocked", v, mailSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.browser.mail.remote_content_blocked", mailSrc, cid, "Mail DisableURLLoading managed policy not observed", mailErr, now))
	}
}

func (c CertsLogsMDMSoftwareCollector) collectWorkloads(
	b *domain.Batch,
	hostID, cid string,
	now time.Time,
	procSet map[string]bool,
	procsOK bool,
	emit func(domain.Observation),
) {
	homes, homesErr := userHomeDirs(c.Host)

	resetGaps(c.Host)
	// 1. Container runtime detection (Docker / OrbStack / Colima).
	var candidateSockets = []string{"/var/run/docker.sock"}
	for _, h := range homes {
		candidateSockets = append(candidateSockets,
			path.Join(h, ".docker", "run", "docker.sock"),
			path.Join(h, ".orbstack", "run", "docker.sock"),
			path.Join(h, ".colima", "default", "docker.sock"),
		)
	}
	containerPresent := procSet["dockerd"] || procSet["com.docker.backend"] || procSet["orbstack"]
	inventoryErr := homesErr
	for _, app := range []string{"/Applications/Docker.app", "/Applications/OrbStack.app"} {
		if st, err := c.Host.Stat(app); err == nil {
			if st.IsDir && !st.IsSymlink {
				containerPresent = true
			} else {
				inventoryErr = errors.New("unverified application location")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			inventoryErr = err
		}
	}
	issues := 0
	foundSocket := false
	for _, sp := range candidateSockets {
		st, err := c.Host.Stat(sp)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				inventoryErr = err
			}
			continue
		}
		if st.IsSymlink || st.Mode&0o170000 != 0o140000 {
			inventoryErr = errors.New("unverified socket location")
			continue
		}
		containerPresent = true
		foundSocket = true
		df := toDomainFile(hostID, "runtime_socket", st)
		b.Files = append(b.Files, df)
		b.Observations = append(b.Observations, fileMetadataObs(df, cid, now))
		if st.Mode&0o002 != 0 {
			issues++
		}
	}
	const source = "runtime app and socket metadata"
	if !containerPresent && (inventoryErr != nil || !procsOK) {
		for _, key := range []string{"macos.workloads.container.present", "macos.workloads.container.socket_perm_issues", "macos.workloads.container.tcp_exposed"} {
			emit(obsUnknown(hostID, key, source, cid, "runtime inventory is incomplete", inventoryErr, now))
		}
	} else {
		emit(obsBool(hostID, "macos.workloads.container.present", containerPresent, source, cid, now))
		if !containerPresent {
			emit(obsNA(hostID, "macos.workloads.container.tcp_exposed", "no_container_runtime", source, cid, now))
			emit(obsNA(hostID, "macos.workloads.container.socket_perm_issues", "no_container_runtime", source, cid, now))
		} else {
			if foundSocket && (issues > 0 || inventoryErr == nil) {
				emit(obsInt(hostID, "macos.workloads.container.socket_perm_issues", issues, source, cid, now))
			} else {
				emit(obsUnknown(hostID, "macos.workloads.container.socket_perm_issues", source, cid, "runtime socket metadata incomplete", inventoryErr, now))
			}
			// A port binding says nothing about peer authentication. Avoid reading
			// per-user daemon files or inferring TLS state from a port number.
			sockets, err := completeSockets(c.Host)
			if err != nil {
				emit(obsUnknown(hostID, "macos.workloads.container.tcp_exposed", "sysctl:pcblist_n", cid, "TCP listener inventory incomplete", err, now))
			} else {
				bound := false
				for _, s := range sockets {
					if strings.HasPrefix(s.Proto, "tcp") && s.State == "LISTEN" && (s.LocalPort == 2375 || s.LocalPort == 2376) && !darwinplat.IsLoopbackAddr(s.LocalAddr) {
						bound = true
						break
					}
				}
				emit(obsBool(hostID, "macos.workloads.container.tcp_exposed", bound, "sysctl:pcblist_n", cid, now))
			}
		}
	}

	resetGaps(c.Host)
	// 2. Local SQL / NoSQL / CI runner detection from process table + live sockets.
	workloadSocks, workloadSockErr := completeSockets(c.Host)
	if procsOK {
		sqlPresent := procSet["postgres"] || procSet["mysqld"] || procSet["mariadbd"]
		nosqlPresent := procSet["redis-server"] || procSet["mongod"]
		ciPresent := procSet["runner.listener"] || procSet["gitlab-runner"] || procSet["buildkite-agent"]

		emit(obsBool(hostID, "macos.workloads.db.sql_present", sqlPresent, "sysctl:kern.proc.all", cid, now))
		if !sqlPresent {
			emit(obsNA(hostID, "macos.workloads.db.sql_exposed_count", "no_sql_db", "sysctl:kern.proc.all", cid, now))
		} else if workloadSockErr == nil {
			sqlExp := countNonLoopbackPorts(workloadSocks, 3306, 5432, 1433)
			emit(obsInt(hostID, "macos.workloads.db.sql_exposed_count", sqlExp, "sysctl:pcblist_n", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.workloads.db.sql_exposed_count", "xnu:sockets", cid, "local SQL listener bind addresses require socket table inspection", workloadSockErr, now))
		}

		emit(obsBool(hostID, "macos.workloads.db.nosql_present", nosqlPresent, "sysctl:kern.proc.all", cid, now))
		if !nosqlPresent {
			emit(obsNA(hostID, "macos.workloads.db.nosql_exposed_count", "no_nosql_db", "sysctl:kern.proc.all", cid, now))
		} else if workloadSockErr == nil {
			nosqlExp := countNonLoopbackPorts(workloadSocks, 6379, 27017, 11211, 9200)
			emit(obsInt(hostID, "macos.workloads.db.nosql_exposed_count", nosqlExp, "sysctl:pcblist_n", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.workloads.db.nosql_exposed_count", "xnu:sockets", cid, "local NoSQL listener bind addresses require socket table inspection", workloadSockErr, now))
		}

		emit(obsBool(hostID, "macos.workloads.ci_runner.present", ciPresent, "sysctl:kern.proc.all", cid, now))
		if !ciPresent {
			emit(obsNA(hostID, "macos.workloads.ci_runner.isolated", "no_ci_runner", "sysctl:kern.proc.all", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.workloads.ci_runner.isolated", "sysctl:kern.proc.all", cid, "CI runner isolation requires inspecting runner configuration and sandbox boundaries", nil, now))
		}
	} else {
		for _, k := range []string{
			"macos.workloads.db.sql_present",
			"macos.workloads.db.sql_exposed_count",
			"macos.workloads.db.nosql_present",
			"macos.workloads.db.nosql_exposed_count",
			"macos.workloads.ci_runner.present",
			"macos.workloads.ci_runner.isolated",
		} {
			emit(obsUnknown(hostID, k, "sysctl:kern.proc.all", cid, "process enumeration unavailable", nil, now))
		}
	}

	if workloadSockErr == nil {
		devHTTPExp := countNonLoopbackPorts(workloadSocks, 3000, 3001, 4000, 4200, 5000, 5173, 8000, 8080, 8081, 8888, 9000)
		emit(obsInt(hostID, "macos.workloads.dev_http.non_loopback_count", devHTTPExp, "sysctl:pcblist_n", cid, now))
		aiListeners := make([]workstation.Listener, 0, len(workloadSocks))
		for _, sk := range workloadSocks {
			if sk.State == "LISTEN" {
				aiListeners = append(aiListeners, workstation.Listener{
					Proto:       sk.Proto,
					LocalAddr:   sk.LocalAddr,
					LocalPort:   int(sk.LocalPort),
					ProcessName: sk.ProcessName,
				})
			}
		}
		exposedAI := workstation.AuditAIListeners(aiListeners)
		emit(obsInt(hostID, "macos.workloads.ai.exposed_count", len(exposedAI), "sysctl:pcblist_n", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.workloads.dev_http.non_loopback_count", "xnu:sockets", cid, "dev HTTP server listener addresses require socket table inspection", workloadSockErr, now))
	}

	resetGaps(c.Host)
	// 3. SSH client ForwardAgent & ~/.ssh permissions (NEVER reading private keys!).
	fwdAgentGlobal := false
	sshCfgChecked := false
	checkSSHClientConfig := func(p string) {
		raw, err := c.Host.ReadFile(p, MaxConfigBytes)
		if err != nil {
			return
		}
		sshCfgChecked = true
		inWildcardHost := true
		for _, rawLine := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(stripInlineHashComment(rawLine))
			if l == "" {
				continue
			}
			sep := strings.IndexAny(l, " \t=")
			if sep <= 0 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(l[:sep]))
			val := strings.TrimSpace(l[sep:])
			if strings.HasPrefix(val, "=") {
				val = strings.TrimSpace(val[1:])
			}
			if key == "" || val == "" {
				continue
			}
			switch key {
			case "host":
				inWildcardHost = false
				for _, pat := range strings.Fields(val) {
					if pat == "*" {
						inWildcardHost = true
					}
				}
			case "match":
				inWildcardHost = strings.EqualFold(val, "all")
			case "forwardagent":
				if inWildcardHost && strings.EqualFold(val, "yes") {
					fwdAgentGlobal = true
				}
			}
		}
	}
	checkSSHClientConfig("/etc/ssh/ssh_config")
	for _, h := range homes {
		checkSSHClientConfig(path.Join(h, ".ssh", "config"))
	}
	if sshCfgChecked {
		emit(obsBool(hostID, "macos.workloads.ssh.global_forward_agent_enabled", fwdAgentGlobal, "/etc/ssh/ssh_config", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.workloads.ssh.global_forward_agent_enabled", "/etc/ssh/ssh_config", cid, "SSH client configuration unreadable", nil, now))
	}

	resetGaps(c.Host)
	// ~/.ssh private key & directory permissions, ~/.aws, ~/.kube/config, ~/.gitconfig, dev secrets.
	if homesErr == nil {
		sshKeyIssues := 0
		sshKeyBlocked := false
		sshDirChecked := false

		awsIssues := 0
		awsBlocked := false
		awsDirChecked := false

		kubePresent := false
		kubeIssues := 0

		gitHelper := ""
		gitChecked := false

		devSecretIssues := 0
		devSecretChecked := false

		for _, h := range homes {
			// ~/.ssh
			sshDir := path.Join(h, ".ssh")
			if st, err := c.Host.Stat(sshDir); err == nil {
				sshDirChecked = true
				if (st.Mode & 0o077) != 0 {
					sshKeyIssues++
				}
				if entries, _, derr := c.Host.ReadDir(sshDir, 128); derr == nil {
					for _, name := range entries {
						if strings.HasPrefix(name, "id_") && !strings.HasSuffix(name, ".pub") {
							if kst, kerr := c.Host.Stat(path.Join(sshDir, name)); kerr == nil {
								if (kst.Mode & 0o077) != 0 {
									sshKeyIssues++
								}
							} else {
								sshKeyBlocked = true
							}
						}
					}
				}
			}

			// ~/.aws (NEVER read credentials content!)
			awsDir := path.Join(h, ".aws")
			if st, err := c.Host.Stat(awsDir); err == nil {
				awsDirChecked = true
				if (st.Mode & 0o077) != 0 {
					awsIssues++
				}
				if entries, _, derr := c.Host.ReadDir(awsDir, 64); derr == nil {
					for _, name := range entries {
						if name == "credentials" {
							if cst, cerr := c.Host.Stat(path.Join(awsDir, name)); cerr == nil {
								if (cst.Mode & 0o077) != 0 {
									awsIssues++
								}
							} else {
								awsBlocked = true
							}
						}
					}
				}
			}

			// ~/.kube/config (metadata stat only, never reading tokens!)
			kubeCfg := path.Join(h, ".kube", "config")
			if st, err := c.Host.Stat(kubeCfg); err == nil {
				kubePresent = true
				if (st.Mode & 0o077) != 0 {
					kubeIssues++
				}
			}

			if raw, err := c.Host.ReadFile(path.Join(h, ".gitconfig"), MaxConfigBytes); err == nil {
				gitHelper = combineGitHelpers(gitHelper, parseGitCredentialHelper(string(raw)))
				gitChecked = true
			} else if !errors.Is(err, os.ErrNotExist) {
				gitHelper = combineGitHelpers(gitHelper, opaqueHelper)
			}

			// Dev secret files in home root (stat only, NEVER read contents!).
			for _, sf := range []string{".env", ".npmrc", ".pypirc"} {
				if st, err := c.Host.Stat(path.Join(h, sf)); err == nil {
					devSecretChecked = true
					if (st.Mode & 0o077) != 0 {
						devSecretIssues++
					}
				}
			}
		}

		if sshKeyIssues > 0 || (sshDirChecked && !sshKeyBlocked) {
			emit(obsInt(hostID, "macos.workloads.ssh.private_key_perm_issues", sshKeyIssues, "~/.ssh", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.workloads.ssh.private_key_perm_issues", "~/.ssh", cid, "SSH private key metadata protected by privacy blocklist or ~/.ssh not present", nil, now))
		}

		if awsIssues > 0 || (awsDirChecked && !awsBlocked) {
			emit(obsInt(hostID, "macos.workloads.cloud_cli.cred_perm_issues", awsIssues, "~/.aws", cid, now))
		} else if awsBlocked {
			emit(obsUnknown(hostID, "macos.workloads.cloud_cli.cred_perm_issues", "~/.aws", cid, "cloud CLI credential metadata protected by privacy blocklist", darwinplat.ErrPrivacyBlocked, now))
		} else {
			emit(obsNA(hostID, "macos.workloads.cloud_cli.cred_perm_issues", "no_aws_dir", "~/.aws", cid, now))
		}

		emit(obsBool(hostID, "macos.workloads.kubeconfig.present", kubePresent, "~/.kube/config", cid, now))
		if kubePresent {
			emit(obsInt(hostID, "macos.workloads.kubeconfig.perm_issues", kubeIssues, "~/.kube/config", cid, now))
		} else {
			emit(obsNA(hostID, "macos.workloads.kubeconfig.perm_issues", "no_kubeconfig", "~/.kube/config", cid, now))
		}

		if gitChecked && gitHelper != opaqueHelper {
			if gitHelper == "" {
				gitHelper = "none"
			}
			emit(obsObserved(hostID, domain.GitHelperKey, gitHelper, "~/.gitconfig", cid, now))
		} else {
			emit(obsUnknown(hostID, domain.GitHelperKey, "~/.gitconfig", cid, "Git helper configuration was unavailable or could not be classified safely.", nil, now))
		}

		if devSecretChecked {
			emit(obsInt(hostID, "macos.workloads.dev_secrets.perm_issues", devSecretIssues, "~/.env", cid, now))
		} else {
			emit(obsInt(hostID, "macos.workloads.dev_secrets.perm_issues", 0, "/Users", cid, now))
		}
	} else {
		for _, k := range []string{
			"macos.workloads.ssh.private_key_perm_issues",
			"macos.workloads.cloud_cli.cred_perm_issues",
			"macos.workloads.kubeconfig.present",
			"macos.workloads.kubeconfig.perm_issues",
			"macos.workloads.git.credential_helper",
			"macos.workloads.dev_secrets.perm_issues",
		} {
			emit(obsUnknown(hostID, k, "/Users", cid, "/Users directory unreadable", homesErr, now))
		}
	}
}

func (c CertsLogsMDMSoftwareCollector) collectIntegrity(hostID, cid string, now time.Time, procs []darwinplat.ProcessEntry, procsOK bool, procSet map[string]bool, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// 1. /etc/hosts hijack check.
	if raw, err := c.Host.ReadFile("/etc/hosts", MaxConfigBytes); err == nil {
		unexpected := countUnexpectedHostsEntries(string(raw))
		emit(obsInt(hostID, "macos.integrity.hosts.unexpected_entries_count", unexpected, "/etc/hosts", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.integrity.hosts.unexpected_entries_count", "/etc/hosts", cid, "/etc/hosts unreadable", err, now))
	}

	resetGaps(c.Host)
	// 2. Network proxy check (/Library/Preferences/SystemConfiguration/preferences.plist).
	if prefDict, err := c.Host.ReadPlist("/Library/Preferences/SystemConfiguration/preferences.plist"); err == nil {
		proxies := countActiveSystemProxies(prefDict)
		emit(obsInt(hostID, "macos.integrity.proxy.unexpected_config_count", proxies, "/Library/Preferences/SystemConfiguration/preferences.plist", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.integrity.proxy.unexpected_config_count", "/Library/Preferences/SystemConfiguration/preferences.plist", cid, "SystemConfiguration preferences unreadable", err, now))
	}

	resetGaps(c.Host)
	// 3. Hidden executables in /Users/Shared and /private/tmp.
	suspicious := 0
	checked := 0
	for _, d := range []string{"/Users/Shared", "/private/tmp"} {
		entries, _, err := c.Host.ReadDir(d, darwinplat.DefaultMaxDirEntries)
		if err != nil {
			continue
		}
		checked++
		for _, name := range entries {
			if !strings.HasPrefix(name, ".") || name == ".localized" {
				continue
			}
			if st, serr := c.Host.Stat(path.Join(d, name)); serr == nil && st.IsRegular && (st.Mode&0o111) != 0 {
				suspicious++
			}
		}
	}
	if checked > 0 {
		emit(obsInt(hostID, "macos.integrity.shared_tmp.suspicious_count", suspicious, "/Users/Shared", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.integrity.shared_tmp.suspicious_count", "/Users/Shared", cid, "/Users/Shared and /private/tmp unavailable", nil, now))
	}

	resetGaps(c.Host)
	// 4. Local bin unsigned Mach-O binaries (/usr/local/bin, /opt/homebrew/bin bounded).
	unsignedBin := 0
	binChecked := 0
	inspected := 0
	for _, d := range []string{"/usr/local/bin", "/opt/homebrew/bin"} {
		entries, _, err := c.Host.ReadDir(d, MaxLocalBinInspect)
		if err != nil {
			continue
		}
		binChecked++
		for _, name := range entries {
			if inspected >= MaxLocalBinInspect {
				break
			}
			if strings.HasPrefix(name, ".") {
				continue
			}
			bp := path.Join(d, name)
			if st, serr := c.Host.Stat(bp); serr == nil && st.IsRegular && (st.Mode&0o111) != 0 {
				inspected++
				if mi, merr := c.Host.InspectMachO(bp); merr == nil && !mi.HasCodeSignature {
					unsignedBin++
				}
			}
		}
	}
	if binChecked > 0 {
		emit(obsInt(hostID, "macos.integrity.local_bin.unsigned_count", unsignedBin, "/usr/local/bin", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.integrity.local_bin.unsigned_count", "/usr/local/bin", cid, "local bin directories not present", nil, now))
	}

	resetGaps(c.Host)
	// 5. Running processes executing from deleted binaries (using native proc_pidpath + Stat).
	if procsOK {
		deletedExecs := 0
		checkedExecs := 0
		for _, p := range procs {
			if !strings.HasPrefix(p.Executable, "/") {
				continue
			}
			checkedExecs++
			if _, serr := c.Host.Stat(p.Executable); errors.Is(serr, os.ErrNotExist) {
				deletedExecs++
			}
		}
		if checkedExecs > 0 {
			emit(obsInt(hostID, "macos.integrity.deleted_running_exec_count", deletedExecs, "syscall:proc_pidpath", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.integrity.deleted_running_exec_count", "syscall:proc_pidpath", cid, "running process executable paths unavailable", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.integrity.deleted_running_exec_count", "sysctl:kern.proc.all", cid, "process enumeration unavailable", nil, now))
	}

	// Remaining runtime/baseline-drift integrity controls require baseline history or kernel hooks -> Unknown.
	for _, k := range []string{
		"macos.integrity.clock_skew_anomalies_count",
		"macos.integrity.launchdaemon_hash_drift_count",
		"macos.integrity.privileged_helper_tamper_count",
		"macos.integrity.kext_cache_tamper_count",
		"macos.integrity.unverified_root_ca_injection_count",
	} {
		emit(obsUnknown(hostID, k, "integrity:baseline", cid, "requires prior integrity baseline or privileged kernel inspection", nil, now))
	}
}

func countNonLoopbackPorts(socks []darwinplat.SocketEntry, ports ...uint16) int {
	want := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		want[p] = true
	}
	count := 0
	for _, s := range socks {
		if s.State == "LISTEN" && want[s.LocalPort] && !darwinplat.IsLoopbackAddr(s.LocalAddr) {
			count++
		}
	}
	return count
}

func parseHomebrewAnalytics(gitCfg string, gitReadable, allowEnv bool) (disabled bool, known bool) {
	if allowEnv {
		if v := strings.TrimSpace(os.Getenv("HOMEBREW_NO_ANALYTICS")); v != "" && v != "0" {
			return true, true
		}
	}
	if !gitReadable {
		return false, false
	}
	inBrew := false
	for _, raw := range strings.Split(gitCfg, "\n") {
		line, _, _ := strings.Cut(raw, "#")
		line, _, _ = strings.Cut(line, ";")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inBrew = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "homebrew")
			continue
		}
		if inBrew {
			if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "analyticsdisabled") {
				val := strings.ToLower(strings.TrimSpace(v))
				return val == "true" || val == "1" || val == "yes", true
			}
		}
	}
	// Homebrew enables analytics by default when git config is present and analyticsdisabled is not set.
	return false, true
}

func parseAuditControl(content string) (authFlags, adminFlags, retentionOK bool, minfree int, minfreeOK bool) {
	for _, raw := range strings.Split(content, "\n") {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "flags":
			toks := strings.Split(v, ",")
			hasLo, hasAA, hasAD, hasFM := false, false, false, false
			for _, t := range toks {
				t = strings.TrimSpace(t)
				switch t {
				case "lo", "-lo":
					hasLo = true
				case "aa", "-aa":
					hasAA = true
				case "ad", "-ad":
					hasAD = true
				case "fm", "-fm":
					hasFM = true
				case "all", "-all":
					hasLo, hasAA, hasAD, hasFM = true, true, true, true
				}
			}
			authFlags = hasLo && hasAA
			adminFlags = hasAD && hasFM
		case "expire-after":
			if hasPositiveAuditRetention(v) {
				retentionOK = true
			}
		case "minfree":
			if n, err := strconv.Atoi(v); err == nil {
				minfree = n
				minfreeOK = true
			}
		}
	}
	return authFlags, adminFlags, retentionOK, minfree, minfreeOK
}

func hasPositiveAuditRetention(v string) bool {
	for _, tok := range strings.Fields(v) {
		up := strings.ToUpper(tok)
		if up == "AND" || up == "OR" || len(tok) < 2 {
			continue
		}
		switch tok[len(tok)-1] {
		case 's', 'h', 'd', 'w', 'y', 'B', 'K', 'M', 'G':
		default:
			continue
		}
		if n, err := strconv.Atoi(tok[:len(tok)-1]); err == nil && n > 0 {
			return true
		}
	}
	return false
}

func isEOLHomebrewFormula(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "python@3.8", "python@3.9", "python@3.7",
		"node@14", "node@16", "node@18",
		"ruby@2.6", "ruby@2.7", "ruby@3.0",
		"php@7.4", "php@8.0", "openssl@1.1":
		return true
	default:
		return false
	}
}

func pathExists(host darwinplat.HostReader, p string) bool {
	_, err := host.Stat(p)
	return err == nil
}

func countUnexpectedHostsEntries(content string) int {
	sensitiveDomains := []string{
		"apple.com", "icloud.com",
		"github.com", "google.com", "brew.sh", "swscan.apple.com",
	}
	sensitivePrefixes := []string{"ocsp.", "crl."}
	unexpected := 0
	for _, raw := range strings.Split(content, "\n") {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, host := range fields[1:] {
			hl := strings.ToLower(host)
			if hl == "localhost" || hl == "broadcasthost" || hl == "ip6-localhost" || hl == "ip6-loopback" {
				continue
			}
			matched := false
			for _, dom := range sensitiveDomains {
				if hl == dom || strings.HasSuffix(hl, "."+dom) {
					matched = true
					break
				}
			}
			if !matched {
				for _, pref := range sensitivePrefixes {
					if strings.HasPrefix(hl, pref) || strings.Contains(hl, "."+pref) {
						matched = true
						break
					}
				}
			}
			if matched {
				unexpected++
			}
		}
	}
	return unexpected
}

func countActiveSystemProxies(prefDict map[string]any) int {
	netServices, ok := darwinplat.PlistDict(prefDict, "NetworkServices")
	if !ok {
		return 0
	}
	count := 0
	for _, rawSvc := range netServices {
		svcMap, ok := rawSvc.(map[string]any)
		if !ok {
			continue
		}
		proxies, ok := darwinplat.PlistDict(svcMap, "Proxies")
		if !ok {
			continue
		}
		for _, key := range []string{"HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable"} {
			if en, ok := plistBoolAny(proxies, key); ok && en {
				count++
			}
		}
	}
	return count
}
