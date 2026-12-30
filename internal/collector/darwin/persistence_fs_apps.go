package darwin

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
	"time"

	darwinauthz "github.com/jasonachkar/lasa/internal/authz/darwin"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// PersistenceFSAppsCollector collects macOS Domains 9, 10, 11, 12, and 13
// (macos-launch, macos-startup, macos-filesystem, macos-apps, macos-sandbox)
// plus Mach-O Gatekeeper app signature metrics and DYLD injection checks.
// It uses internal/authz/darwin for non-admin tamper evaluation and pure-Go
// Mach-O inspection with zero subprocess execution.
type PersistenceFSAppsCollector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c PersistenceFSAppsCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-persistence-fs-apps",
		Version:  "1",
		Features: []string{"macos-launch", "macos-startup", "macos-filesystem", "macos-apps", "macos-sandbox"},
	}
}

func (c PersistenceFSAppsCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "darwin-persistence-fs-apps"
	b = collector.Begin(cid, "macOS LaunchDaemons/Agents, startup hooks, filesystem permissions, and /Applications Mach-O hardening")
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

	seenFiles := map[string]bool{}
	addFile := func(kind string, st darwinplat.FileStat) domain.File {
		df := toDomainFile(hostID, kind, st)
		if !seenFiles[df.ID] {
			seenFiles[df.ID] = true
			b.Files = append(b.Files, df)
			b.Observations = append(b.Observations, fileMetadataObs(df, cid, now))
		}
		return df
	}

	gaps := &gapHost{HostReader: c.Host}
	c.Host = gaps
	emit := func(o domain.Observation) {
		o = gaps.guard(o)
		b.Observations = append(b.Observations, o)
		recordCoverage(&b.Coverage, o)
	}

	sys, _ := c.Host.Sysctl()
	isARM64 := sys.ARM64 || strings.EqualFold(sys.Machine, "arm64")

	// Domain 9: macos-launch
	c.collectLaunchItems(ctx, &b, hostID, cid, now, addFile, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// Domain 10: macos-startup
	c.collectStartup(ctx, hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// Domain 11: macos-filesystem
	c.collectFilesystem(ctx, hostID, cid, now, addFile, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// Domains 12 & 13: macos-apps & macos-sandbox
	c.collectAppsAndSandbox(ctx, &b, hostID, cid, now, isARM64, addFile, emit)

	return b
}

func (c PersistenceFSAppsCollector) collectLaunchItems(
	ctx context.Context,
	b *domain.Batch,
	hostID, cid string,
	now time.Time,
	addFile func(string, darwinplat.FileStat) domain.File,
	emit func(domain.Observation),
) {
	var (
		daemonPlistPerms  int
		daemonBinPerms    int
		daemonUnsigned    int
		globalPlistPerms  int
		globalUnsafeBin   int
		userSuspicious    int
		userUnsigned      int
		helperUnsigned    int
		helperPerms       int
		suspiciousTrigger int
		unexpectedRunLoad int
		dyldEnvCount      int
	)

	// Each group of counts is bounded only by the directories that feed it.
	causes := map[string]error{}
	track := func(group string) {
		if g, ok := c.Host.(*gapHost); ok && causes[group] == nil {
			causes[group] = g.cause
		}
		resetGaps(c.Host)
	}
	boundedBy := func(groups ...string) {
		g, ok := c.Host.(*gapHost)
		if !ok {
			return
		}
		g.cause = nil
		for _, group := range groups {
			g.note(causes[group])
		}
	}

	inspectLaunchDir := func(dir, scope string) bool {
		entries, _, err := c.Host.ReadDir(dir, MaxLaunchItems)
		if err != nil {
			return errors.Is(err, os.ErrNotExist)
		}
		if dirSt, serr := c.Host.Stat(dir); serr == nil {
			addFile("directory", dirSt)
		}
		for _, name := range entries {
			if cancelled(ctx) {
				return false
			}
			if !strings.HasSuffix(name, ".plist") || strings.HasPrefix(name, ".") {
				continue
			}
			plistPath := path.Join(dir, name)
			st, serr := c.Host.Stat(plistPath)
			if serr != nil {
				continue
			}
			dfPlist := addFile(scope, st)
			plistMeta := toAuthzFileMeta(st, true)
			ancs := ancestorsMeta(c.Host, plistPath, true)
			plistMod := darwinauthz.NonAdminCanModifyPath(ancs, plistMeta)
			plistInsecure := plistMod.Outcome == darwinauthz.Allow || (scope != "user_launch_agent" && (st.UID != 0 || (st.Mode&0o022) != 0))
			if plistMod.Outcome == darwinauthz.Allow {
				b.Observations = append(b.Observations, obsObserved(dfPlist.ID, "darwin.authz.non_admin_modifiable", plistMod.Reason, plistPath, cid, now))
			}

			dict, perr := c.Host.ReadPlist(plistPath)
			if perr != nil {
				continue
			}
			label, _ := darwinplat.PlistString(dict, "Label")
			if label == "" {
				label = strings.TrimSuffix(name, ".plist")
			}
			execPath := launchItemExecutable(dict)
			runAtLoad, _ := plistBoolAny(dict, "RunAtLoad")

			svc := domain.Service{
				ID:            domain.Hash(hostID, "darwin-launch", scope, label, plistPath),
				Name:          label,
				Configuration: plistPath,
				Source:        scope,
			}
			b.Services = append(b.Services, svc)
			if execPath != "" {
				b.Observations = append(b.Observations, obsObserved(svc.ID, "darwin.launch.program", execPath, plistPath, cid, now))
			}

			if hasDYLDEnv(dict) {
				dyldEnvCount++
			}
			if hasSuspiciousLaunchTrigger(dict) {
				suspiciousTrigger++
			}

			binWritable := false
			binUnsigned := false
			if execPath != "" && strings.HasPrefix(execPath, "/") {
				if est, eerr := c.Host.Stat(execPath); eerr == nil {
					dfBin := addFile("launch_executable", est)
					binMeta := toAuthzFileMeta(est, true)
					binAncs := ancestorsMeta(c.Host, execPath, true)
					binMod := darwinauthz.NonAdminCanModifyPath(binAncs, binMeta)
					if binMod.Outcome == darwinauthz.Allow {
						binWritable = true
						b.Observations = append(b.Observations, obsObserved(dfBin.ID, "darwin.authz.non_admin_modifiable", binMod.Reason, execPath, cid, now))
					} else if scope != "user_launch_agent" && (est.Mode&0o002) != 0 {
						binWritable = true
					}
					if est.IsRegular {
						if mi, merr := c.Host.InspectMachO(execPath); merr == nil {
							if !mi.HasCodeSignature || mi.CodeSignature.AdHoc {
								binUnsigned = true
							}
							if mi.DisableLibraryValidation || mi.AllowDYLDEnvVars {
								b.Observations = append(b.Observations, obsObserved(dfBin.ID, "darwin.macho.weakened_code_integrity", weakenedFlagsLabel(mi), execPath, cid, now))
							}
						}
					}
				}
			}

			switch scope {
			case "launch_daemon":
				if plistInsecure {
					daemonPlistPerms++
				}
				if binWritable {
					daemonBinPerms++
				}
				if binUnsigned {
					daemonUnsigned++
				}
				if runAtLoad && !strings.HasPrefix(label, "com.apple.") && (binUnsigned || binWritable) {
					unexpectedRunLoad++
				}
			case "launch_agent":
				if plistInsecure {
					globalPlistPerms++
				}
				if binWritable || binUnsigned {
					globalUnsafeBin++
				}
				if runAtLoad && !strings.HasPrefix(label, "com.apple.") && (binUnsigned || binWritable) {
					unexpectedRunLoad++
				}
			case "user_launch_agent":
				if isSuspiciousUserPath(execPath) {
					userSuspicious++
				}
				if binUnsigned {
					userUnsigned++
				}
			}
		}
		return true
	}

	resetGaps(c.Host)
	daemonsOK := inspectLaunchDir("/Library/LaunchDaemons", "launch_daemon")
	track("daemons")
	globalOK := inspectLaunchDir("/Library/LaunchAgents", "launch_agent")
	track("global")

	userOK := true
	if homes, err := userHomeDirs(c.Host); err == nil {
		for _, h := range homes {
			if !inspectLaunchDir(path.Join(h, "Library", "LaunchAgents"), "user_launch_agent") {
				userOK = false
			}
		}
	} else {
		userOK = false
	}

	track("user")

	// PrivilegedHelperTools (/Library/PrivilegedHelperTools).
	helpersOK := false
	if entries, _, err := c.Host.ReadDir("/Library/PrivilegedHelperTools", MaxLaunchItems); err == nil {
		helpersOK = true
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			hp := path.Join("/Library/PrivilegedHelperTools", name)
			st, serr := c.Host.Stat(hp)
			if serr != nil {
				continue
			}
			dfHelper := addFile("privileged_helper", st)
			meta := toAuthzFileMeta(st, true)
			mod := darwinauthz.NonAdminCanModifyPath(ancestorsMeta(c.Host, hp, true), meta)
			if mod.Outcome == darwinauthz.Allow || st.UID != 0 || (st.Mode&0o022) != 0 {
				helperPerms++
				if mod.Outcome == darwinauthz.Allow {
					b.Observations = append(b.Observations, obsObserved(dfHelper.ID, "darwin.authz.non_admin_modifiable", mod.Reason, hp, cid, now))
				}
			}
			if st.IsRegular {
				if mi, merr := c.Host.InspectMachO(hp); merr == nil {
					if !mi.HasCodeSignature || mi.CodeSignature.AdHoc {
						helperUnsigned++
					}
				}
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		helpersOK = true
	}

	track("helpers")

	boundedBy("daemons")
	if daemonsOK {
		emit(obsInt(hostID, "macos.launch.daemons.plist_perm_issues", daemonPlistPerms, "/Library/LaunchDaemons", cid, now))
		emit(obsInt(hostID, "macos.launch.daemons.binary_perm_issues", daemonBinPerms, "/Library/LaunchDaemons", cid, now))
		emit(obsInt(hostID, "macos.launch.daemons.unsigned_binary_count", daemonUnsigned, "/Library/LaunchDaemons", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.launch.daemons.plist_perm_issues", "/Library/LaunchDaemons", cid, "/Library/LaunchDaemons unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.launch.daemons.binary_perm_issues", "/Library/LaunchDaemons", cid, "/Library/LaunchDaemons unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.launch.daemons.unsigned_binary_count", "/Library/LaunchDaemons", cid, "/Library/LaunchDaemons unreadable", nil, now))
	}

	boundedBy("global")
	if globalOK {
		emit(obsInt(hostID, "macos.launch.global_agents.plist_perm_issues", globalPlistPerms, "/Library/LaunchAgents", cid, now))
		emit(obsInt(hostID, "macos.launch.global_agents.unsafe_binary_count", globalUnsafeBin, "/Library/LaunchAgents", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.launch.global_agents.plist_perm_issues", "/Library/LaunchAgents", cid, "/Library/LaunchAgents unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.launch.global_agents.unsafe_binary_count", "/Library/LaunchAgents", cid, "/Library/LaunchAgents unreadable", nil, now))
	}

	boundedBy("user")
	if userOK || userSuspicious > 0 || userUnsigned > 0 {
		emit(obsInt(hostID, "macos.launch.user_agents.suspicious_path_count", userSuspicious, "~/Library/LaunchAgents", cid, now))
		emit(obsInt(hostID, "macos.launch.user_agents.unsigned_count", userUnsigned, "~/Library/LaunchAgents", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.launch.user_agents.suspicious_path_count", "~/Library/LaunchAgents", cid, "user LaunchAgents directories inaccessible", nil, now))
		emit(obsUnknown(hostID, "macos.launch.user_agents.unsigned_count", "~/Library/LaunchAgents", cid, "user LaunchAgents directories inaccessible", nil, now))
	}

	boundedBy("helpers")
	if helpersOK {
		emit(obsInt(hostID, "macos.launch.privileged_helpers.unsigned_count", helperUnsigned, "/Library/PrivilegedHelperTools", cid, now))
		emit(obsInt(hostID, "macos.launch.privileged_helpers.perm_issues", helperPerms, "/Library/PrivilegedHelperTools", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.launch.privileged_helpers.unsigned_count", "/Library/PrivilegedHelperTools", cid, "/Library/PrivilegedHelperTools unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.launch.privileged_helpers.perm_issues", "/Library/PrivilegedHelperTools", cid, "/Library/PrivilegedHelperTools unreadable", nil, now))
	}

	boundedBy("daemons", "global", "user")
	if daemonsOK || globalOK {
		emit(obsInt(hostID, "macos.launch.suspicious_triggers_count", suspiciousTrigger, "/Library/LaunchDaemons", cid, now))
		emit(obsInt(hostID, "macos.launch.unexpected_run_at_load_count", unexpectedRunLoad, "/Library/LaunchDaemons", cid, now))
		emit(obsInt(hostID, "macos.launch.dyld_env_injection_count", dyldEnvCount, "/Library/LaunchDaemons", cid, now))
		emit(obsInt(hostID, "macos.integrity.dyld_injection_count", dyldEnvCount, "/Library/LaunchDaemons", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.launch.suspicious_triggers_count", "/Library/LaunchDaemons", cid, "launchd directories unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.launch.unexpected_run_at_load_count", "/Library/LaunchDaemons", cid, "launchd directories unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.launch.dyld_env_injection_count", "/Library/LaunchDaemons", cid, "launchd directories unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.integrity.dyld_injection_count", "/Library/LaunchDaemons", cid, "launchd directories unreadable", nil, now))
	}
}

func (c PersistenceFSAppsCollector) collectStartup(ctx context.Context, hostID, cid string, now time.Time, emit func(domain.Observation)) {
	// BTM & AuthorizationDB are root/protected databases.
	emit(obsUnknown(hostID, "macos.startup.btm.unverified_count", "/var/db/com.apple.backgroundtaskmanagement", cid, "Background Task Management database requires privileged inspection", nil, now))
	if ni, ok := nativeInspector(c.Host); ok {
		if auth, aerr := ni.InspectAuthDB(); aerr == nil {
			emit(obsInt(hostID, "macos.startup.authdb.unexpected_hooks_count", auth.UnexpectedHooks, "/var/db/auth.db", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.startup.authdb.unexpected_hooks_count", "/var/db/auth.db", cid, "AuthorizationDB requires root privileges", aerr, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.startup.authdb.unexpected_hooks_count", "/var/db/auth.db", cid, "AuthorizationDB requires privileged SQLite inspection", nil, now))
	}

	resetGaps(c.Host)
	// SecurityAgentPlugins.
	if entries, _, err := c.Host.ReadDir("/Library/Security/SecurityAgentPlugins", 128); err == nil {
		unsafe := 0
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			p := path.Join("/Library/Security/SecurityAgentPlugins", name)
			if st, serr := c.Host.Stat(p); serr == nil {
				if st.UID != 0 || (st.Mode&0o022) != 0 {
					unsafe++
				}
			}
		}
		emit(obsInt(hostID, "macos.startup.auth_plugins.unsafe_count", unsafe, "/Library/Security/SecurityAgentPlugins", cid, now))
	} else if errors.Is(err, os.ErrNotExist) {
		emit(obsInt(hostID, "macos.startup.auth_plugins.unsafe_count", 0, "/Library/Security/SecurityAgentPlugins", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.auth_plugins.unsafe_count", "/Library/Security/SecurityAgentPlugins", cid, "SecurityAgentPlugins unreadable", err, now))
	}

	resetGaps(c.Host)
	// Cron / at jobs (/var/at/tabs & /etc/crontab).
	cronIssues := 0
	cronReadable := false
	if raw, err := c.Host.ReadFile("/etc/crontab", MaxConfigBytes); err == nil {
		cronReadable = true
		cronIssues += countSuspiciousCronLines(string(raw))
	} else if errors.Is(err, os.ErrNotExist) {
		cronReadable = true
	}
	if tabs, _, err := c.Host.ReadDir("/var/at/tabs", 128); err == nil {
		cronReadable = true
		for _, name := range tabs {
			if strings.HasPrefix(name, ".") {
				continue
			}
			if raw, rerr := c.Host.ReadFile(path.Join("/var/at/tabs", name), MaxConfigBytes); rerr == nil {
				cronIssues += countSuspiciousCronLines(string(raw))
			} else {
				cronReadable = false
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		cronReadable = false
	}
	if cronReadable || cronIssues > 0 {
		emit(obsInt(hostID, "macos.startup.cron_at.suspicious_jobs_count", cronIssues, "/var/at/tabs", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.cron_at.suspicious_jobs_count", "/var/at/tabs", cid, "/var/at/tabs unreadable without root privileges", nil, now))
	}

	resetGaps(c.Host)
	// Periodic scripts (/etc/periodic/{daily,weekly,monthly}).
	periodicIssues := 0
	periodicChecked := 0
	for _, sub := range []string{"/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly"} {
		entries, _, err := c.Host.ReadDir(sub, 128)
		if err != nil {
			continue
		}
		periodicChecked++
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			if st, serr := c.Host.Stat(path.Join(sub, name)); serr == nil {
				if st.UID != 0 || (st.Mode&0o022) != 0 {
					periodicIssues++
				}
			}
		}
	}
	if periodicChecked > 0 {
		emit(obsInt(hostID, "macos.startup.periodic.perm_issues", periodicIssues, "/etc/periodic", cid, now))
	} else if _, perr := c.Host.Stat("/etc/periodic"); errors.Is(perr, os.ErrNotExist) {
		// Apple removed the legacy periodic(8) subsystem in macOS 15 Sequoia+.
		emit(obsNA(hostID, "macos.startup.periodic.perm_issues", "periodic_removed_in_macos", "/etc/periodic", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.periodic.perm_issues", "/etc/periodic", cid, "/etc/periodic directories unavailable", nil, now))
	}

	resetGaps(c.Host)
	// System shell profiles (/etc/profile, /etc/zprofile, /etc/zshrc, /etc/bashrc).
	shellIssues := 0
	shellChecked := 0
	for _, sp := range []string{"/etc/profile", "/etc/zprofile", "/etc/zshrc", "/etc/bashrc"} {
		if st, err := c.Host.Stat(sp); err == nil {
			shellChecked++
			if st.UID != 0 || (st.Mode&0o022) != 0 {
				shellIssues++
			}
		}
	}
	if shellChecked > 0 {
		emit(obsInt(hostID, "macos.startup.shell_profiles.perm_issues", shellIssues, "/etc/zprofile", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.shell_profiles.perm_issues", "/etc/zprofile", cid, "system shell profiles unavailable", nil, now))
	}

	resetGaps(c.Host)
	// Emond rules (/etc/emond.d/rules).
	if entries, _, err := c.Host.ReadDir("/etc/emond.d/rules", 128); err == nil {
		active := 0
		for _, name := range entries {
			if strings.HasSuffix(name, ".plist") && !strings.HasPrefix(name, ".") {
				if raw, rerr := c.Host.ReadFile(path.Join("/etc/emond.d/rules", name), MaxConfigBytes); rerr == nil && len(raw) > 20 {
					if strings.Contains(string(raw), "runCommand") {
						active++
					}
				}
			}
		}
		emit(obsInt(hostID, "macos.startup.emond.active_rules_count", active, "/etc/emond.d/rules", cid, now))
	} else if errors.Is(err, os.ErrNotExist) {
		emit(obsInt(hostID, "macos.startup.emond.active_rules_count", 0, "/etc/emond.d/rules", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.emond.active_rules_count", "/etc/emond.d/rules", cid, "/etc/emond.d/rules unreadable", err, now))
	}

	resetGaps(c.Host)
	// System plugins (/Library/Internet Plug-Ins).
	if entries, _, err := c.Host.ReadDir("/Library/Internet Plug-Ins", 128); err == nil {
		unsigned := 0
		for _, name := range entries {
			if strings.HasPrefix(name, ".") || name == "Disabled Plug-Ins" {
				continue
			}
			bp := path.Join("/Library/Internet Plug-Ins", name)
			if execPath := resolveBundleExecutable(c.Host, bp); execPath != "" {
				if mi, merr := c.Host.InspectMachO(execPath); merr == nil {
					if !mi.HasCodeSignature || mi.CodeSignature.AdHoc {
						unsigned++
					}
				}
			}
		}
		emit(obsInt(hostID, "macos.startup.plugins.unsigned_count", unsigned, "/Library/Internet Plug-Ins", cid, now))
	} else if errors.Is(err, os.ErrNotExist) {
		emit(obsInt(hostID, "macos.startup.plugins.unsigned_count", 0, "/Library/Internet Plug-Ins", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.plugins.unsigned_count", "/Library/Internet Plug-Ins", cid, "Internet Plug-Ins unreadable", err, now))
	}

	resetGaps(c.Host)
	// PAM integrity (/etc/pam.d).
	if entries, _, err := c.Host.ReadDir("/etc/pam.d", 128); err == nil {
		pamIssues := 0
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			p := path.Join("/etc/pam.d", name)
			if st, serr := c.Host.Stat(p); serr == nil {
				if st.UID != 0 || (st.Mode&0o022) != 0 {
					pamIssues++
				}
			}
			if raw, rerr := c.Host.ReadFile(p, MaxConfigBytes); rerr == nil {
				for _, line := range strings.Split(string(raw), "\n") {
					l := strings.TrimSpace(line)
					if l == "" || strings.HasPrefix(l, "#") {
						continue
					}
					if strings.Contains(l, "/tmp/") || strings.Contains(l, "/Users/") || strings.Contains(l, "/var/tmp/") {
						pamIssues++
					}
				}
			}
		}
		emit(obsInt(hostID, "macos.startup.pam.integrity_issues", pamIssues, "/etc/pam.d", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.pam.integrity_issues", "/etc/pam.d", cid, "/etc/pam.d unreadable", err, now))
	}

	resetGaps(c.Host)
	// Legacy LoginHook / LogoutHook in com.apple.loginwindow.plist.
	if lwDict, lwSrc, err := readPlistWithManaged(c.Host, "/Library/Managed Preferences/com.apple.loginwindow.plist", "/Library/Preferences/com.apple.loginwindow.plist"); err == nil {
		hooks := 0
		if lh, ok := darwinplat.PlistString(lwDict, "LoginHook"); ok && strings.TrimSpace(lh) != "" {
			hooks++
		}
		if loh, ok := darwinplat.PlistString(lwDict, "LogoutHook"); ok && strings.TrimSpace(loh) != "" {
			hooks++
		}
		emit(obsInt(hostID, "macos.startup.login_hooks.count", hooks, lwSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.startup.login_hooks.count", "/Library/Preferences/com.apple.loginwindow.plist", cid, "loginwindow plist unreadable", err, now))
	}
	_ = ctx
}

func (c PersistenceFSAppsCollector) collectFilesystem(
	ctx context.Context,
	hostID, cid string,
	now time.Time,
	addFile func(string, darwinplat.FileStat) domain.File,
	emit func(domain.Observation),
) {
	resetGaps(c.Host)
	// 1. /Applications world-writable & unowned entries.
	if entries, _, err := c.Host.ReadDir("/Applications", MaxAppBundles); err == nil {
		ww := 0
		unowned := 0
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			ap := path.Join("/Applications", name)
			if st, serr := c.Host.Stat(ap); serr == nil {
				if (st.Mode & 0o002) != 0 {
					ww++
				}
				if st.UID == 99 || st.UID == 0xfffffffe {
					unowned++
				}
			}
		}
		emit(obsInt(hostID, "macos.filesystem.applications.world_writable_count", ww, "/Applications", cid, now))
		emit(obsInt(hostID, "macos.filesystem.applications.unowned_count", unowned, "/Applications", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.applications.world_writable_count", "/Applications", cid, "/Applications unreadable", err, now))
		emit(obsUnknown(hostID, "macos.filesystem.applications.unowned_count", "/Applications", cid, "/Applications unreadable", err, now))
	}

	resetGaps(c.Host)
	// 2. /Library critical directories world-writable check.
	libDirs := []string{"/Library", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Library/Preferences", "/Library/PrivilegedHelperTools", "/Library/Scripts"}
	libWW := 0
	libChecked := 0
	for _, d := range libDirs {
		if st, err := c.Host.Stat(d); err == nil {
			libChecked++
			if (st.Mode&0o002) != 0 && (st.Mode&0o1000) == 0 {
				libWW++
			}
		}
	}
	if libChecked > 0 {
		emit(obsInt(hostID, "macos.filesystem.library.world_writable_count", libWW, "/Library", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.library.world_writable_count", "/Library", cid, "/Library directories unavailable", nil, now))
	}

	resetGaps(c.Host)
	// 3. /usr/local & /opt/homebrew prefix permissions (must never be world-writable).
	localDirs := []string{"/usr/local", "/usr/local/bin", "/opt/homebrew", "/opt/homebrew/bin"}
	localIssues := 0
	localChecked := 0
	for _, d := range localDirs {
		if st, err := c.Host.Stat(d); err == nil {
			localChecked++
			if (st.Mode & 0o002) != 0 {
				localIssues++
			}
		}
	}
	if localChecked > 0 {
		emit(obsInt(hostID, "macos.filesystem.local_prefix.perm_issues", localIssues, "/usr/local", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.local_prefix.perm_issues", "/usr/local", cid, "local prefix directories not present", nil, now))
	}

	resetGaps(c.Host)
	// 4. PATH entries from /etc/paths and /etc/paths.d/*.
	var pathEntries []string
	pathsRead := false
	if raw, err := c.Host.ReadFile("/etc/paths", MaxConfigBytes); err == nil {
		pathsRead = true
		for _, line := range strings.Split(string(raw), "\n") {
			if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
				pathEntries = append(pathEntries, l)
			}
		}
	}
	if entries, _, err := c.Host.ReadDir("/etc/paths.d", 64); err == nil {
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			if raw, rerr := c.Host.ReadFile(path.Join("/etc/paths.d", name), MaxConfigBytes); rerr == nil {
				pathsRead = true
				for _, line := range strings.Split(string(raw), "\n") {
					if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
						pathEntries = append(pathEntries, l)
					}
				}
			}
		}
	}
	if pathsRead {
		writableDirs := 0
		relativeEntries := 0
		for _, pe := range pathEntries {
			if pe == "." || pe == ".." || !strings.HasPrefix(pe, "/") {
				relativeEntries++
				continue
			}
			if st, err := c.Host.Stat(pe); err == nil {
				if (st.Mode & 0o002) != 0 {
					writableDirs++
				}
			}
		}
		emit(obsInt(hostID, "macos.filesystem.path.writable_dirs_count", writableDirs, "/etc/paths", cid, now))
		emit(obsInt(hostID, "macos.filesystem.path.relative_entries_count", relativeEntries, "/etc/paths", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.path.writable_dirs_count", "/etc/paths", cid, "/etc/paths unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.filesystem.path.relative_entries_count", "/etc/paths", cid, "/etc/paths unreadable", nil, now))
	}

	resetGaps(c.Host)
	// 5. Bounded SUID/SGID check in non-SIP local/shared binary directories.
	// Full disk SUID/SGID sweep is intentionally bounded; inspect writable/local executable dirs.
	suidDirs := []string{"/usr/local/bin", "/opt/homebrew/bin", "/Users/Shared", "/private/tmp"}
	suidCount := 0
	sgidCount := 0
	suidChecked := 0
	for _, d := range suidDirs {
		entries, _, err := c.Host.ReadDir(d, darwinplat.DefaultMaxDirEntries)
		if err != nil {
			continue
		}
		suidChecked++
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			if st, serr := c.Host.Stat(path.Join(d, name)); serr == nil && st.IsRegular {
				if (st.Mode & 0o4000) != 0 {
					suidCount++
				}
				if (st.Mode & 0o2000) != 0 {
					sgidCount++
				}
			}
		}
	}
	if suidChecked > 0 {
		emit(obsInt(hostID, "macos.filesystem.suid.unexpected_count", suidCount, "/usr/local/bin", cid, now))
		emit(obsInt(hostID, "macos.filesystem.sgid.unexpected_count", sgidCount, "/usr/local/bin", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.suid.unexpected_count", "/usr/local/bin", cid, "local binary directories unavailable for SUID check", nil, now))
		emit(obsUnknown(hostID, "macos.filesystem.sgid.unexpected_count", "/usr/local/bin", cid, "local binary directories unavailable for SGID check", nil, now))
	}

	resetGaps(c.Host)
	// 6. Sticky bit on world-writable shared/temp directories.
	stickyIssues := 0
	stickyChecked := 0
	for _, d := range []string{"/private/tmp", "/private/var/tmp", "/Users/Shared"} {
		if st, err := c.Host.Stat(d); err == nil && st.IsDir {
			stickyChecked++
			if (st.Mode&0o002) != 0 && (st.Mode&0o1000) == 0 {
				stickyIssues++
			}
		}
	}
	if stickyChecked > 0 {
		emit(obsInt(hostID, "macos.filesystem.world_writable_unsticky_count", stickyIssues, "/private/tmp", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.world_writable_unsticky_count", "/private/tmp", cid, "temp/shared directories unavailable", nil, now))
	}

	resetGaps(c.Host)
	// 7. /etc/sudoers and /etc/sudoers.d permissions.
	sudoPermIssues := 0
	sudoStatOK := false
	if st, err := c.Host.Stat("/etc/sudoers"); err == nil {
		sudoStatOK = true
		addFile("sudoers", st)
		if st.UID != 0 || (st.Mode&0o027) != 0 {
			sudoPermIssues++
		}
	}
	if st, err := c.Host.Stat("/etc/sudoers.d"); err == nil {
		sudoStatOK = true
		if st.UID != 0 || (st.Mode&0o022) != 0 {
			sudoPermIssues++
		}
	}
	if sudoStatOK {
		emit(obsInt(hostID, "macos.filesystem.sudoers.perm_issues", sudoPermIssues, "/etc/sudoers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.sudoers.perm_issues", "/etc/sudoers", cid, "/etc/sudoers metadata unavailable", nil, now))
	}

	resetGaps(c.Host)
	// 8. /etc/ssh/sshd_config permissions.
	if st, err := c.Host.Stat("/etc/ssh/sshd_config"); err == nil {
		issues := 0
		if st.UID != 0 || (st.Mode&0o022) != 0 {
			issues++
		}
		emit(obsInt(hostID, "macos.filesystem.ssh_config.perm_issues", issues, "/etc/ssh/sshd_config", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.ssh_config.perm_issues", "/etc/ssh/sshd_config", cid, "/etc/ssh/sshd_config metadata unavailable", err, now))
	}

	resetGaps(c.Host)
	// 9. BSD flags on SIP-protected system roots (/System, /usr/bin).
	bsdViolations := 0
	bsdChecked := 0
	for _, sp := range []string{"/System", "/usr/bin"} {
		if st, err := c.Host.Stat(sp); err == nil {
			bsdChecked++
			if (st.BSDFlags & darwinauthz.FlagSFRestricted) == 0 {
				bsdViolations++
			}
		}
	}
	if bsdChecked > 0 {
		emit(obsInt(hostID, "macos.filesystem.bsd_flags.violation_count", bsdViolations, "/System", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.bsd_flags.violation_count", "/System", cid, "system root BSD flags unavailable", nil, now))
	}

	resetGaps(c.Host)
	// 10. Privileged symlink checks.
	symIssues := 0
	symChecked := 0
	for _, pp := range []string{"/Library/LaunchDaemons", "/Library/PrivilegedHelperTools", "/etc/sudoers", "/etc/ssh/sshd_config"} {
		if st, err := c.Host.Stat(pp); err == nil {
			symChecked++
			if st.IsSymlink {
				symIssues++
			}
		}
	}
	if symChecked > 0 {
		emit(obsInt(hostID, "macos.filesystem.privileged_symlink_issues", symIssues, "/Library/LaunchDaemons", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.privileged_symlink_issues", "/Library/LaunchDaemons", cid, "privileged paths unavailable for symlink check", nil, now))
	}

	resetGaps(c.Host)
	// 11. /Users/* home directory permissions (must not be world-writable; group/world write forbidden).
	if homes, err := userHomeDirs(c.Host); err == nil {
		homeIssues := 0
		for _, h := range homes {
			if st, serr := c.Host.Stat(h); serr == nil {
				if (st.Mode & 0o022) != 0 {
					homeIssues++
				}
			}
		}
		emit(obsInt(hostID, "macos.filesystem.home_dirs.perm_issues", homeIssues, "/Users", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.filesystem.home_dirs.perm_issues", "/Users", cid, "/Users directory unreadable", err, now))
	}
	_ = ctx
}

func (c PersistenceFSAppsCollector) collectAppsAndSandbox(
	ctx context.Context,
	b *domain.Batch,
	hostID, cid string,
	now time.Time,
	isARM64 bool,
	addFile func(string, darwinplat.FileStat) domain.File,
	emit func(domain.Observation),
) {
	entries, _, err := c.Host.ReadDir("/Applications", MaxAppBundles)
	if err != nil {
		for _, k := range []string{
			"macos.gatekeeper.apps.unsigned_count",
			"macos.gatekeeper.apps.adhoc_signed_count",
			"macos.gatekeeper.apps.unnotarized_count",
			"macos.apps.missing_hardened_runtime_count",
			"macos.apps.get_task_allow_count",
			"macos.apps.disable_library_validation_count",
			"macos.apps.allow_dyld_env_count",
			"macos.apps.allow_unsigned_exec_mem_count",
			"macos.apps.unexpected_allow_jit_count",
			"macos.apps.non_pie_count",
			"macos.apps.allow_stack_exec_count",
			"macos.apps.insecure_rpath_dylib_count",
			"macos.apps.exec_heap_count",
			"macos.apps.non_native_arch_count",
			"macos.apps.bundle_symlink_escape_count",
			"macos.apps.privileged_tools_unsigned_count",
			"macos.apps.broken_seal_count",
			"macos.sandbox.unsandboxed_desktop_apps_count",
			"macos.sandbox.unrestricted_fs_exception_count",
			"macos.sandbox.sensitive_ro_exception_count",
			"macos.sandbox.unexpected_net_server_count",
			"macos.sandbox.unexpected_hw_entitlement_count",
			"macos.sandbox.unexpected_av_entitlement_count",
			"macos.sandbox.broad_mach_ipc_exception_count",
			"macos.sandbox.apple_events_escape_count",
		} {
			emit(obsUnknown(hostID, k, "/Applications", cid, "/Applications directory unreadable", err, now))
		}
		c.collectSandboxContainers(hostID, cid, now, emit)
		return
	}

	var (
		unsignedApps      int
		adhocApps         int
		missingHR         int
		getTaskAllow      int
		disableLibVal     int
		allowDYLDEnv      int
		allowUnsignedExec int
		allowJIT          int
		nonPIE            int
		allowStackExec    int
		insecureRPath     int
		execHeap          int
		nonNativeArch     int
		symlinkEscape     int
		privToolsUnsigned int
		unsandboxed       int
		unrestrictedFS    int
		sensitiveRO       int
		netServer         int
		hwEnt             int
		avEnt             int
		broadMach         int
		appleEvents       int
	)

	var sealVC domain.VerificationCoverage
	var lastSealErr error
	for _, name := range entries {
		if cancelled(ctx) {
			sealVC.Skipped++
			sealVC.Truncated = true
			break
		}
		if !strings.HasSuffix(name, ".app") || strings.HasPrefix(name, ".") {
			continue
		}
		bundlePath := path.Join("/Applications", name)
		rootSt, rerr := c.Host.Stat(bundlePath)
		if rerr != nil {
			continue
		}
		dfBundle := addFile("app_bundle", rootSt)

		// Check bundle symlink escapes on Contents / Contents/MacOS.
		contentsPath := path.Join(bundlePath, "Contents")
		if cst, cerr := c.Host.Stat(contentsPath); cerr == nil && cst.IsSymlink && escapesBundle(bundlePath, cst.SymlinkTarget) {
			symlinkEscape++
		}

		execPath := resolveBundleExecutable(c.Host, bundlePath)
		if execPath == "" {
			continue
		}
		execSt, eerr := c.Host.Stat(execPath)
		if eerr != nil {
			continue
		}
		if execSt.IsSymlink && escapesBundle(bundlePath, execSt.SymlinkTarget) {
			symlinkEscape++
			continue
		}
		_ = addFile("app_executable", execSt)
		b.Observations = append(b.Observations, obsObserved(dfBundle.ID, "darwin.app.executable", execPath, bundlePath, cid, now))

		// Evaluate non-admin tamper risk on app bundle via authz/darwin.
		bundleDec := darwinauthz.NonAdminCanModifyAppBundle(toAuthzFileMeta(rootSt, true), toAuthzFileMeta(execSt, true))
		if bundleDec.Outcome == darwinauthz.Allow {
			b.Observations = append(b.Observations, obsObserved(dfBundle.ID, "darwin.authz.non_admin_modifiable_bundle", bundleDec.Reason, bundlePath, cid, now))
		}

		// Cryptographic offline Mach-O + bundle seal verification (bounded to prevent DoS).
		const maxAppSealChecks = 64
		sealVC.TotalApplicable++
		sealVC.Discovered++
		if sealVC.Verified+sealVC.Unavailable >= maxAppSealChecks {
			sealVC.Skipped++
			sealVC.Truncated = true
		} else if sv, sverr := darwinplat.VerifyMachOSignature(execPath, bundlePath); sverr == nil {
			sealVC.Verified++
			sealBroken := !sv.AllSlicesValid ||
				(sv.ResourceSealPresent && !sv.ResourceSealValid) ||
				(sv.Nested != nil && sv.Nested.Failed > 0)
			if sealBroken {
				sealVC.Failed++
			}
		} else {
			sealVC.Unavailable++
			if lastSealErr == nil {
				lastSealErr = sverr
			}
		}

		// Inspect main Mach-O executable in pure Go.
		mi, merr := c.Host.InspectMachO(execPath)
		if merr == nil {
			if !mi.HasCodeSignature {
				unsignedApps++
			} else if mi.CodeSignature.AdHoc {
				adhocApps++
			}
			if !mi.HasCodeSignature || !mi.CodeSignature.HardenedRuntime {
				missingHR++
			}
			if mi.GetTaskAllow {
				getTaskAllow++
			}
			if mi.DisableLibraryValidation {
				disableLibVal++
			}
			if mi.AllowDYLDEnvVars {
				allowDYLDEnv++
			}
			if mi.DisableLibraryValidation || mi.AllowDYLDEnvVars {
				b.Observations = append(b.Observations, obsObserved(dfBundle.ID, "darwin.macho.weakened_code_integrity", weakenedFlagsLabel(mi), execPath, cid, now))
			}
			if mi.AllowUnsignedExecutableMemory {
				allowUnsignedExec++
			}
			if mi.AllowJIT {
				allowJIT++
			}
			if !mi.PIE {
				nonPIE++
			}
			if mi.AllowStackExecution {
				allowStackExec++
			}
			if len(mi.InsecureDylibs) > 0 {
				insecureRPath++
			}
			if !mi.NoHeapExecution {
				execHeap++
			}
			if isARM64 && !hasARM64Slice(mi) {
				nonNativeArch++
			}

			// Domain 13: Sandbox entitlements.
			if !mi.AppSandbox {
				unsandboxed++
			}
			if hasUnrestrictedFSException(mi.Entitlements) {
				unrestrictedFS++
			}
			if hasSensitiveROException(mi.Entitlements) {
				sensitiveRO++
			}
			if bval, ok := plistBoolAny(mi.Entitlements, "com.apple.security.network.server"); ok && bval {
				netServer++
			}
			if hasHardwareEntitlement(mi.Entitlements) {
				hwEnt++
			}
			if hasAVEntitlement(mi.Entitlements) {
				avEnt++
			}
			if hasBroadMachIPC(mi.Entitlements) {
				broadMach++
			}
			if hasAppleEventsEntitlement(mi.Entitlements) {
				appleEvents++
			}
		}

		// Check bundled privileged helpers under Contents/Library/LaunchServices.
		lsDir := path.Join(bundlePath, "Contents", "Library", "LaunchServices")
		if helpers, _, herr := c.Host.ReadDir(lsDir, 32); herr == nil {
			for _, h := range helpers {
				if strings.HasPrefix(h, ".") {
					continue
				}
				hp := path.Join(lsDir, h)
				if hmi, hmerr := c.Host.InspectMachO(hp); hmerr == nil {
					if !hmi.HasCodeSignature || hmi.CodeSignature.AdHoc {
						privToolsUnsigned++
					}
				}
			}
		}
	}

	emit(obsInt(hostID, "macos.gatekeeper.apps.unsigned_count", unsignedApps, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.gatekeeper.apps.adhoc_signed_count", adhocApps, "/Applications", cid, now))
	// Offline notarization ticket validation cannot establish Apple notarization
	// without Apple's cryptographic ticket verification / online revocation check.
	emit(obsUnknown(hostID, "macos.gatekeeper.apps.unnotarized_count", "/Applications", cid, "notarization ticket verification requires Apple ticket/online verification (not inferred from marker presence)", nil, now))
	sealVC.ComputeComplete()
	sealLim := sealVC.LimitationString("/Applications bundle seals")
	if sealVC.Failed > 0 {
		o := obsInt(hostID, "macos.apps.broken_seal_count", sealVC.Failed, "/Applications", cid, now)
		if !sealVC.CoverageComplete {
			o.Completeness = "partial"
		}
		o.Limitations = append(o.Limitations, sealLim)
		emit(o)
	} else if sealVC.CoverageComplete {
		o := obsInt(hostID, "macos.apps.broken_seal_count", 0, "/Applications", cid, now)
		o.Completeness = "complete"
		o.Limitations = append(o.Limitations, sealLim)
		emit(o)
	} else if sealVC.TotalApplicable == 0 {
		emit(obsNA(hostID, "macos.apps.broken_seal_count", "no_applications_discovered", "/Applications", cid, now))
	} else {
		o := obsUnknown(hostID, "macos.apps.broken_seal_count", "/Applications", cid, "incomplete offline bundle seal verification: "+sealLim, lastSealErr, now)
		if sealVC.Verified > 0 {
			o.ReasonCode = domain.ReasonPartialEvidence
			o.Completeness = "partial"
		}
		o.Limitations = append(o.Limitations, sealLim)
		emit(o)
	}

	emit(obsInt(hostID, "macos.apps.missing_hardened_runtime_count", missingHR, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.get_task_allow_count", getTaskAllow, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.disable_library_validation_count", disableLibVal, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.allow_dyld_env_count", allowDYLDEnv, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.allow_unsigned_exec_mem_count", allowUnsignedExec, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.unexpected_allow_jit_count", allowJIT, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.non_pie_count", nonPIE, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.allow_stack_exec_count", allowStackExec, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.insecure_rpath_dylib_count", insecureRPath, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.exec_heap_count", execHeap, "/Applications", cid, now))
	if isARM64 {
		emit(obsInt(hostID, "macos.apps.non_native_arch_count", nonNativeArch, "/Applications", cid, now))
	} else {
		emit(obsNA(hostID, "macos.apps.non_native_arch_count", "x86_64_not_applicable", "/Applications", cid, now))
	}
	emit(obsInt(hostID, "macos.apps.bundle_symlink_escape_count", symlinkEscape, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.apps.privileged_tools_unsigned_count", privToolsUnsigned, "/Applications", cid, now))

	// Domain 13: Sandbox entitlements.
	emit(obsInt(hostID, "macos.sandbox.unsandboxed_desktop_apps_count", unsandboxed, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.unrestricted_fs_exception_count", unrestrictedFS, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.sensitive_ro_exception_count", sensitiveRO, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.unexpected_net_server_count", netServer, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.unexpected_hw_entitlement_count", hwEnt, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.unexpected_av_entitlement_count", avEnt, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.broad_mach_ipc_exception_count", broadMach, "/Applications", cid, now))
	emit(obsInt(hostID, "macos.sandbox.apple_events_escape_count", appleEvents, "/Applications", cid, now))

	c.collectSandboxContainers(hostID, cid, now, emit)
}

func (c PersistenceFSAppsCollector) collectSandboxContainers(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	homes, err := userHomeDirs(c.Host)
	if err != nil {
		emit(obsUnknown(hostID, "macos.sandbox.container_perm_issues", "~/Library/Containers", cid, "/Users unreadable", err, now))
		emit(obsUnknown(hostID, "macos.sandbox.group_container_perm_issues", "~/Library/Group Containers", cid, "/Users unreadable", err, now))
		return
	}

	checkContainerRoot := func(sub string) (int, bool) {
		issues := 0
		checked := 0
		for _, h := range homes {
			dir := path.Join(h, "Library", sub)
			entries, _, derr := c.Host.ReadDir(dir, darwinplat.DefaultMaxDirEntries)
			if derr != nil {
				continue
			}
			checked++
			for _, name := range entries {
				if strings.HasPrefix(name, ".") {
					continue
				}
				if st, serr := c.Host.Stat(path.Join(dir, name)); serr == nil {
					if (st.Mode & 0o022) != 0 {
						issues++
					}
				}
			}
		}
		return issues, checked > 0
	}

	if issues, ok := checkContainerRoot("Containers"); ok {
		emit(obsInt(hostID, "macos.sandbox.container_perm_issues", issues, "~/Library/Containers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sandbox.container_perm_issues", "~/Library/Containers", cid, "user Containers directories inaccessible", nil, now))
	}
	if issues, ok := checkContainerRoot("Group Containers"); ok {
		emit(obsInt(hostID, "macos.sandbox.group_container_perm_issues", issues, "~/Library/Group Containers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sandbox.group_container_perm_issues", "~/Library/Group Containers", cid, "user Group Containers directories inaccessible", nil, now))
	}
}

func launchItemExecutable(dict map[string]any) string {
	if p, ok := darwinplat.PlistString(dict, "Program"); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	if args, ok := darwinplat.PlistStringSlice(dict, "ProgramArguments"); ok && len(args) > 0 {
		return strings.TrimSpace(args[0])
	}
	return ""
}

func hasDYLDEnv(dict map[string]any) bool {
	envDict, ok := darwinplat.PlistDict(dict, "EnvironmentVariables")
	if !ok {
		return false
	}
	for k := range envDict {
		if strings.HasPrefix(strings.ToUpper(k), "DYLD_") {
			return true
		}
	}
	return false
}

func matchesCleanedPrefix(raw string, prefixes ...string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	cleaned := path.Clean(strings.TrimSpace(raw))
	for _, pref := range prefixes {
		if cleaned == pref || strings.HasPrefix(cleaned, pref+"/") {
			return true
		}
	}
	return false
}

func hasSuspiciousLaunchTrigger(dict map[string]any) bool {
	for _, key := range []string{"WatchPaths", "QueueDirectories"} {
		if paths, ok := darwinplat.PlistStringSlice(dict, key); ok {
			for _, p := range paths {
				if matchesCleanedPrefix(p, "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/Users/Shared") {
					return true
				}
			}
		}
	}
	if interval, ok := darwinplat.PlistInt(dict, "StartInterval"); ok && interval > 0 && interval <= 10 {
		return true
	}
	return false
}

func isSuspiciousUserPath(p string) bool {
	if p == "" {
		return false
	}
	lower := strings.ToLower(p)
	return strings.HasPrefix(lower, "/tmp/") ||
		strings.HasPrefix(lower, "/private/tmp/") ||
		strings.HasPrefix(lower, "/var/tmp/") ||
		strings.HasPrefix(lower, "/users/shared/") ||
		strings.Contains(lower, "/downloads/") ||
		strings.HasPrefix(path.Base(p), ".")
}

func countSuspiciousCronLines(content string) int {
	n := 0
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ") ||
			strings.Contains(lower, "/tmp/") || strings.Contains(lower, "base64") ||
			strings.Contains(lower, "python -c") || strings.Contains(lower, "osascript") {
			n++
		}
	}
	return n
}

func resolveBundleExecutable(host darwinplat.HostReader, bundlePath string) string {
	infoPath := path.Join(bundlePath, "Contents", "Info.plist")
	dict, err := host.ReadPlist(infoPath)
	if err != nil {
		return ""
	}
	execName, ok := darwinplat.PlistString(dict, "CFBundleExecutable")
	if !ok || strings.TrimSpace(execName) == "" {
		return ""
	}
	return path.Join(bundlePath, "Contents", "MacOS", execName)
}

func escapesBundle(bundleRoot, target string) bool {
	if target == "" {
		return false
	}
	cleanRoot := path.Clean(bundleRoot)
	resolved := target
	if !strings.HasPrefix(resolved, "/") {
		resolved = path.Clean(path.Join(cleanRoot, "Contents", target))
	} else {
		resolved = path.Clean(resolved)
	}
	return resolved != cleanRoot && !strings.HasPrefix(resolved, cleanRoot+"/")
}

func hasARM64Slice(mi darwinplat.MachOSecurityInfo) bool {
	for _, sl := range mi.Slices {
		if sl.CPU == "arm64" {
			return true
		}
	}
	return false
}

func weakenedFlagsLabel(mi darwinplat.MachOSecurityInfo) string {
	var flags []string
	if mi.DisableLibraryValidation {
		flags = append(flags, "disable-library-validation")
	}
	if mi.AllowDYLDEnvVars {
		flags = append(flags, "allow-dyld-environment-variables")
	}
	return strings.Join(flags, ",")
}

func hasUnrestrictedFSException(ent map[string]any) bool {
	if ent == nil {
		return false
	}
	if paths, ok := darwinplat.PlistStringSlice(ent, "com.apple.security.temporary-exception.files.absolute-path.read-write"); ok {
		for _, p := range paths {
			switch path.Clean(strings.TrimSpace(p)) {
			case "/", "/Users", "/Library", "/etc", "/private/etc", "/System":
				return true
			}
		}
	}
	return false
}

func hasSensitiveROException(ent map[string]any) bool {
	if ent == nil {
		return false
	}
	if paths, ok := darwinplat.PlistStringSlice(ent, "com.apple.security.temporary-exception.files.absolute-path.read-only"); ok {
		for _, p := range paths {
			if matchesCleanedPrefix(p, "/etc", "/private/etc", "/var/db", "/private/var/db", "/Library/Keychains") {
				return true
			}
		}
	}
	return false
}

func hasHardwareEntitlement(ent map[string]any) bool {
	for _, k := range []string{"com.apple.security.device.usb", "com.apple.security.device.bluetooth", "com.apple.security.device.serial"} {
		if v, ok := plistBoolAny(ent, k); ok && v {
			return true
		}
	}
	return false
}

func hasAVEntitlement(ent map[string]any) bool {
	for _, k := range []string{"com.apple.security.device.camera", "com.apple.security.device.audio-input"} {
		if v, ok := plistBoolAny(ent, k); ok && v {
			return true
		}
	}
	return false
}

func hasBroadMachIPC(ent map[string]any) bool {
	if ent == nil {
		return false
	}
	if names, ok := darwinplat.PlistStringSlice(ent, "com.apple.security.temporary-exception.mach-lookup.global-name"); ok && len(names) > 0 {
		return true
	}
	return false
}

func hasAppleEventsEntitlement(ent map[string]any) bool {
	if ent == nil {
		return false
	}
	if v, ok := plistBoolAny(ent, "com.apple.security.automation.apple-events"); ok && v {
		return true
	}
	if targets, ok := darwinplat.PlistStringSlice(ent, "com.apple.security.temporary-exception.apple-events"); ok && len(targets) > 0 {
		return true
	}
	return false
}
