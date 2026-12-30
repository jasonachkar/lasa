package darwin

import (
	"context"
	"math"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// AccountsStoragePrivacyCollector collects macOS Domains 3, 4, and 5
// (macos-accounts, macos-storage, macos-privacy) using strictly read-only,
// privacy-preserving plist, config, and mount inspection. It NEVER reads
// ShadowHashData, Keychain secrets, or TCC-protected personal data.
type AccountsStoragePrivacyCollector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c AccountsStoragePrivacyCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-accounts-storage-privacy",
		Version:  "1",
		Features: []string{"macos-accounts", "macos-storage", "macos-privacy"},
	}
}

func (c AccountsStoragePrivacyCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "darwin-accounts-storage-privacy"
	b = collector.Begin(cid, "macOS local accounts, sudo policy, FileVault/APFS storage, Time Machine, and MDM privacy preferences")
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

	emit := func(o domain.Observation) {
		b.Observations = append(b.Observations, o)
		recordCoverage(&b.Coverage, o)
	}

	// --- Domain 3: macos-accounts ---
	c.collectAccounts(ctx, hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// --- Domain 4: macos-storage ---
	c.collectStorage(ctx, hostID, cid, now, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// --- Domain 5: macos-privacy ---
	c.collectPrivacy(ctx, hostID, cid, now, emit)

	return b
}

func (c AccountsStoragePrivacyCollector) collectAccounts(ctx context.Context, hostID, cid string, now time.Time, emit func(domain.Observation)) {
	// 1. Local directory service accounts (/var/db/dslocal/nodes/Default/users/root.plist & groups/admin.plist).
	// ReadPlist automatically strips ShadowHashData via SanitizePlistDict.
	rootPlistPath := "/var/db/dslocal/nodes/Default/users/root.plist"
	if rootDict, err := c.Host.ReadPlist(rootPlistPath); err == nil {
		rootEnabled := isRootAccountEnabled(rootDict)
		emit(obsBool(hostID, "macos.accounts.root_enabled", rootEnabled, rootPlistPath, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.root_enabled", rootPlistPath, cid, "dslocal root account record unreadable without elevated privileges", err, now))
	}

	adminGroupPath := "/var/db/dslocal/nodes/Default/groups/admin.plist"
	if adminDict, err := c.Host.ReadPlist(adminGroupPath); err == nil {
		users, _ := darwinplat.PlistStringSlice(adminDict, "users")
		// Exclude system account "root" when counting human local administrators.
		count := 0
		for _, u := range users {
			u = strings.TrimSpace(u)
			if u != "" && u != "root" {
				count++
			}
		}
		emit(obsInt(hostID, "macos.accounts.admin_count", count, adminGroupPath, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.admin_count", adminGroupPath, cid, "dslocal admin group plist unreadable without elevated privileges", err, now))
	}

	// 2. Loginwindow preferences.
	lwDict, lwSrc, lwErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.loginwindow.plist",
		"/Library/Preferences/com.apple.loginwindow.plist",
	)
	if lwDict != nil {
		if autoUser, ok := darwinplat.PlistString(lwDict, "autoLoginUser"); ok && strings.TrimSpace(autoUser) != "" {
			emit(obsBool(hostID, "macos.accounts.autologin_enabled", true, lwSrc, cid, now))
		} else {
			emit(obsBool(hostID, "macos.accounts.autologin_enabled", false, lwSrc, cid, now))
		}

		if guest, ok := plistBoolAny(lwDict, "GuestEnabled"); ok {
			emit(obsBool(hostID, "macos.accounts.guest_enabled", guest, lwSrc, cid, now))
		} else if guest, ok := readPrefBool(c.Host, "com.apple.loginwindow", "GuestEnabled"); ok {
			emit(obsBool(hostID, "macos.accounts.guest_enabled", guest, "cfprefs:com.apple.loginwindow", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.accounts.guest_enabled", lwSrc, cid, "GuestEnabled key not explicitly present in loginwindow preferences", nil, now))
		}

		if fullName, ok := plistBoolAny(lwDict, "SHOWFULLNAME"); ok {
			emit(obsBool(hostID, "macos.accounts.loginwindow.show_fullname", fullName, lwSrc, cid, now))
		} else {
			// When com.apple.loginwindow.plist is readable and SHOWFULLNAME is absent,
			// macOS defaults to displaying a list of users (false = insecure default).
			emit(obsBool(hostID, "macos.accounts.loginwindow.show_fullname", false, lwSrc, cid, now))
		}

		if retries, ok := darwinplat.PlistInt(lwDict, "RetriesUntilHint"); ok {
			emit(obsBool(hostID, "macos.accounts.loginwindow.password_hints_enabled", retries > 0, lwSrc, cid, now))
		} else {
			// When com.apple.loginwindow.plist is readable and RetriesUntilHint is absent,
			// macOS defaults to showing password hints after 3 failed attempts (insecure default).
			emit(obsBool(hostID, "macos.accounts.loginwindow.password_hints_enabled", true, lwSrc, cid, now))
		}
	} else {
		for _, k := range []string{
			"macos.accounts.autologin_enabled",
			"macos.accounts.guest_enabled",
			"macos.accounts.loginwindow.show_fullname",
			"macos.accounts.loginwindow.password_hints_enabled",
		} {
			emit(obsUnknown(hostID, k, lwSrc, cid, "com.apple.loginwindow.plist unreadable", lwErr, now))
		}
	}

	// Guest file sharing (AFP / SMB).
	afpDict, afpSrc, afpErr := readPlistWithManaged(c.Host, "/Library/Managed Preferences/com.apple.AppleFileServer.plist", "/Library/Preferences/com.apple.AppleFileServer.plist")
	smbDict, smbSrc, smbErr := readPlistWithManaged(c.Host, "/Library/Managed Preferences/com.apple.smb.server.plist", "/Library/Preferences/SystemConfiguration/com.apple.smb.server.plist")
	afpGuest, afpOK := plistBoolAny(afpDict, "guestAccess")
	smbGuest, smbOK := plistBoolAny(smbDict, "AllowGuestAccess")
	switch {
	case afpOK && smbOK:
		emit(obsBool(hostID, "macos.accounts.guest_shares_enabled", afpGuest || smbGuest, smbSrc, cid, now))
	case smbOK:
		emit(obsBool(hostID, "macos.accounts.guest_shares_enabled", smbGuest, smbSrc, cid, now))
	case afpOK:
		emit(obsBool(hostID, "macos.accounts.guest_shares_enabled", afpGuest, afpSrc, cid, now))
	default:
		// If neither SMB nor AFP daemon is running and launchd disabled.plist confirms
		// file sharing is disabled (or smb.server.plist was readable with no AllowGuestAccess
		// while smbd/AppleFileServer are not running), report NotApplicable when confirmed off.
		procs, partial, perr := c.Host.Processes(MaxProcesses)
		smbRunning, afpRunning := false, false
		if perr == nil {
			for _, p := range procs {
				switch strings.ToLower(p.Comm) {
				case "smbd":
					smbRunning = true
				case "applefileserver":
					afpRunning = true
				}
			}
		}
		if perr == nil && !partial && !smbRunning && !afpRunning && (smbDict != nil || afpDict != nil) {
			emit(obsNA(hostID, "macos.accounts.guest_shares_enabled", "file_sharing_inactive", smbSrc, cid, now))
		} else {
			err := smbErr
			if err == nil {
				err = afpErr
			}
			emit(obsUnknown(hostID, "macos.accounts.guest_shares_enabled", smbSrc, cid, "SMB/AFP guest share preferences not present", err, now))
		}
	}

	// Fast User Switching (.GlobalPreferences MultipleSessionEnabled).
	gpDict, gpSrc, gpErr := readPlistHierarchy(c.Host, ".GlobalPreferences")
	if fus, ok := plistBoolAny(gpDict, "MultipleSessionEnabled"); ok {
		emit(obsBool(hostID, "macos.accounts.fast_user_switching_enabled", fus, gpSrc, cid, now))
	} else if gpDict != nil {
		// When .GlobalPreferences is readable and MultipleSessionEnabled is absent,
		// macOS defaults to Fast User Switching enabled (insecure default).
		emit(obsBool(hostID, "macos.accounts.fast_user_switching_enabled", true, gpSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.fast_user_switching_enabled", gpSrc, cid, "MultipleSessionEnabled not explicitly observed", gpErr, now))
	}

	// 3. Managed Password Policy.
	pwDict, pwSrc, pwErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.mobiledevice.passwordpolicy.plist",
		"/Library/Preferences/com.apple.mobiledevice.passwordpolicy.plist",
	)
	if minLen, ok := darwinplat.PlistInt(pwDict, "minLength"); ok {
		emit(obsInt(hostID, "macos.accounts.pwpolicy.min_length", int(minLen), pwSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.pwpolicy.min_length", pwSrc, cid, "password policy minLength not observable without MDM profile or pwpolicy", pwErr, now))
	}
	if complexReq, ok := plistBoolAny(pwDict, "requireAlphanumeric"); ok {
		emit(obsBool(hostID, "macos.accounts.pwpolicy.complexity_enabled", complexReq, pwSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.pwpolicy.complexity_enabled", pwSrc, cid, "password complexity policy not observed", pwErr, now))
	}
	if maxFail, ok := darwinplat.PlistInt(pwDict, "maxFailedAttempts"); ok {
		emit(obsInt(hostID, "macos.accounts.pwpolicy.max_failed_attempts", int(maxFail), pwSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.pwpolicy.max_failed_attempts", pwSrc, cid, "password lockout policy not observed", pwErr, now))
	}
	if hist, ok := darwinplat.PlistInt(pwDict, "pinHistory"); ok {
		emit(obsInt(hostID, "macos.accounts.pwpolicy.history_count", int(hist), pwSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.pwpolicy.history_count", pwSrc, cid, "password history policy not observed", pwErr, now))
	}

	// 4. Screen lock policy (checks user ByHost, user Preferences, system, and Managed Preferences).
	ssDict, ssSrc, ssErr := readPlistHierarchy(c.Host, "com.apple.screensaver")
	if idle, ok := darwinplat.PlistInt(ssDict, "idleTime"); ok && idle >= 0 && idle <= math.MaxInt32 {
		emit(obsInt(hostID, "macos.accounts.screenlock.idle_timeout_sec", int(idle), ssSrc, cid, now))
	} else if idlePref, ok := readPrefInt(c.Host, "com.apple.screensaver", "idleTime"); ok && idlePref >= 0 {
		emit(obsInt(hostID, "macos.accounts.screenlock.idle_timeout_sec", idlePref, "cfprefs:com.apple.screensaver", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.screenlock.idle_timeout_sec", ssSrc, cid, "screensaver idleTime policy not explicitly configured", ssErr, now))
	}
	askPw, askOK := plistBoolAny(ssDict, "askForPassword")
	if !askOK {
		askPw, askOK = readPrefBool(c.Host, "com.apple.screensaver", "askForPassword")
	}
	var delay int
	var delayOK bool
	if rawDelay, ok := darwinplat.PlistInt(ssDict, "askForPasswordDelay"); ok && rawDelay >= 0 && rawDelay <= math.MaxInt32 {
		delay, delayOK = int(rawDelay), true
	} else if prefDelay, ok := readPrefInt(c.Host, "com.apple.screensaver", "askForPasswordDelay"); ok && prefDelay >= 0 {
		delay, delayOK = prefDelay, true
	}
	switch {
	case askOK && !askPw:
		// Asking for password is disabled -> represent with sentinel > 5 (fail).
		emit(obsInt(hostID, "macos.accounts.screenlock.ask_password_delay_sec", 999999, ssSrc, cid, now))
	case delayOK && (!askOK || askPw):
		emit(obsInt(hostID, "macos.accounts.screenlock.ask_password_delay_sec", delay, ssSrc, cid, now))
	default:
		emit(obsUnknown(hostID, "macos.accounts.screenlock.ask_password_delay_sec", ssSrc, cid, "screensaver password delay policy not observed", ssErr, now))
	}

	// SecureToken / Bootstrap Token health requires privileged sysadminctl/profiles inspection.
	emit(obsUnknown(hostID, "macos.accounts.tokens.healthy", "apfs:securetoken", cid, "SecureToken and Bootstrap Token health requires privileged APFS/MDM inspection", nil, now))

	if cancelled(ctx) {
		return
	}

	// 5. Sudo configuration (/etc/sudoers and /etc/sudoers.d/*).
	c.collectSudo(hostID, cid, now, emit)
}

func (c AccountsStoragePrivacyCollector) collectSudo(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	var allLines []string
	sudoersReadable := false
	raw, err := c.Host.ReadFile("/etc/sudoers", MaxConfigBytes)
	if err == nil {
		sudoersReadable = true
		allLines = append(allLines, strings.Split(string(raw), "\n")...)
	}

	dropInComplete := true
	if entries, _, derr := c.Host.ReadDir("/etc/sudoers.d", 256); derr == nil {
		for _, name := range entries {
			if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.Contains(name, ".") {
				continue
			}
			p := path.Join("/etc/sudoers.d", name)
			if dropRaw, rerr := c.Host.ReadFile(p, MaxConfigBytes); rerr == nil {
				sudoersReadable = true
				allLines = append(allLines, strings.Split(string(dropRaw), "\n")...)
			} else {
				dropInComplete = false
			}
		}
	} else if !os.IsNotExist(derr) {
		dropInComplete = false
	}

	if !sudoersReadable {
		for _, k := range []string{
			"macos.accounts.sudo.nopasswd_count",
			"macos.accounts.sudo.timestamp_timeout_min",
			"macos.accounts.sudo.tty_tickets_enabled",
		} {
			emit(obsUnknown(hostID, k, "/etc/sudoers", cid, "/etc/sudoers is not readable under current process privileges", err, now))
		}
		return
	}

	nopasswd := 0
	timeoutMin := 5 // macOS sudo default is 5 minutes when not overridden
	timeoutObserved := false
	ttyTickets := true // macOS default is tty_tickets enabled unless !tty_tickets or timestamp_type=global
	ttyExplicit := false

	for _, rawLine := range allLines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments only outside quotes (simple conservative scan).
		if idx := strings.IndexByte(line, '#'); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "NOPASSWD:") {
			nopasswd++
		}
		if strings.HasPrefix(upper, "DEFAULTS") {
			rest := strings.TrimSpace(line[len("Defaults"):])
			for _, tok := range strings.Split(rest, ",") {
				tok = strings.TrimSpace(tok)
				lowerTok := strings.ToLower(tok)
				if strings.HasPrefix(lowerTok, "timestamp_timeout=") {
					valStr := strings.TrimSpace(strings.TrimPrefix(lowerTok, "timestamp_timeout="))
					if n, perr := strconv.Atoi(valStr); perr == nil {
						timeoutMin = n
						timeoutObserved = true
					}
				}
				switch lowerTok {
				case "tty_tickets", "timestamp_type=tty":
					ttyTickets = true
					ttyExplicit = true
				case "!tty_tickets", "timestamp_type=global":
					ttyTickets = false
					ttyExplicit = true
				}
			}
		}
	}

	if nopasswd > 0 || dropInComplete {
		emit(obsInt(hostID, "macos.accounts.sudo.nopasswd_count", nopasswd, "/etc/sudoers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.sudo.nopasswd_count", "/etc/sudoers.d", cid, "one or more /etc/sudoers.d drop-ins were unreadable", nil, now))
	}

	if timeoutObserved || dropInComplete {
		emit(obsInt(hostID, "macos.accounts.sudo.timestamp_timeout_min", timeoutMin, "/etc/sudoers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.sudo.timestamp_timeout_min", "/etc/sudoers.d", cid, "sudo timestamp_timeout could not be completely verified", nil, now))
	}

	if ttyExplicit || dropInComplete {
		emit(obsBool(hostID, "macos.accounts.sudo.tty_tickets_enabled", ttyTickets, "/etc/sudoers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.sudo.tty_tickets_enabled", "/etc/sudoers.d", cid, "sudo tty_tickets could not be completely verified", nil, now))
	}
}

func (c AccountsStoragePrivacyCollector) collectStorage(ctx context.Context, hostID, cid string, now time.Time, emit func(domain.Observation)) {
	// FileVault live encryption state via optional NativeInspector (IOKit/APFS).
	// Never claim FileVault is enabled from MDM policy alone!
	if ni, ok := nativeInspector(c.Host); ok {
		if fv, ferr := ni.FileVaultStatus(); ferr == nil {
			emit(obsBool(hostID, "macos.storage.filevault.enabled", fv.Enabled, "iokit:filevault", cid, now))
			if fv.State != "" {
				emit(obsObserved(hostID, "macos.storage.filevault.state", fv.State, "iokit:filevault", cid, now))
			} else {
				emit(obsUnknown(hostID, "macos.storage.filevault.state", "iokit:filevault", cid, "FileVault encryption state string unavailable", nil, now))
			}
			if fv.DataVolumesChecked > 0 {
				emit(obsInt(hostID, "macos.storage.apfs.unencrypted_data_volumes", fv.UnencryptedDataVolumes, "iokit:apfs-volumes", cid, now))
			} else {
				emit(obsUnknown(hostID, "macos.storage.apfs.unencrypted_data_volumes", "iokit:apfs-volumes", cid, "APFS volume encryption flags unavailable", nil, now))
			}
		} else {
			emit(obsUnknown(hostID, "macos.storage.filevault.enabled", "apfs:filevault", cid, "FileVault encryption state requires privileged APFS/IOKit inspection unavailable without subprocesses", ferr, now))
			emit(obsUnknown(hostID, "macos.storage.filevault.state", "apfs:filevault", cid, "FileVault encryption state requires privileged APFS/IOKit inspection", ferr, now))
			emit(obsUnknown(hostID, "macos.storage.apfs.unencrypted_data_volumes", "apfs:volumes", cid, "APFS volume encryption flags require privileged IOKit/DiskArbitration inspection", ferr, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.storage.filevault.enabled", "apfs:filevault", cid, "FileVault encryption state requires privileged APFS/IOKit inspection unavailable without subprocesses", nil, now))
		emit(obsUnknown(hostID, "macos.storage.filevault.state", "apfs:filevault", cid, "FileVault encryption state requires privileged APFS/IOKit inspection", nil, now))
		emit(obsUnknown(hostID, "macos.storage.apfs.unencrypted_data_volumes", "apfs:volumes", cid, "APFS volume encryption flags require privileged IOKit/DiskArbitration inspection", nil, now))
	}
	emit(obsUnknown(hostID, "macos.storage.apfs.stale_snapshot_count", "apfs:snapshots", cid, "APFS local snapshot enumeration requires privileged APFS/fs_snapshot inspection", nil, now))

	// Check MDM FileVault escrow policy if managed.
	fvDict, fvSrc, fvErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.MCX.FileVault2.plist",
		"/Library/Preferences/com.apple.MCX.FileVault2.plist",
	)
	if fvDict != nil {
		escrow, escrowOK := plistBoolAny(fvDict, "UseRecoveryKey")
		if v, ok := plistBoolAny(fvDict, "DontAllowFDEDisable"); ok && !escrowOK {
			escrow = v
			escrowOK = true
		}
		if escrowOK {
			emit(obsBool(hostID, "macos.storage.filevault.recovery_escrowed", escrow, fvSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.storage.filevault.recovery_escrowed", fvSrc, cid, "FileVault recovery key escrow setting not observed", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.storage.filevault.recovery_escrowed", fvSrc, cid, "FileVault recovery escrow metadata unavailable", fvErr, now))
	}

	// Power management (DestroyFVKeyOnStandby, Hibernate Mode), including host-UUID plists
	// and top-level "AC Power" / "Battery Power" profiles used by modern macOS.
	power := readPowerConfig(c.Host)
	for _, o := range powerObservations(power, hostID, "macos.storage.pmset.destroy_fv_key_on_standby", "DestroyFVKeyOnStandby", cid, now,
		boolSetting, func(a, b int64) bool { return a == 0 && b != 0 }, func(v int64) bool { return v == 0 }) {
		emit(o)
	}
	for _, o := range powerObservations(power, hostID, "macos.storage.pmset.hibernate_mode", "Hibernate Mode", cid, now,
		func(v int64) string { return strconv.FormatInt(v, 10) }, func(a, b int64) bool { return a != 25 && b == 25 }, func(v int64) bool { return v != 25 }) {
		emit(o)
	}

	// Time Machine (/Library/Preferences/com.apple.TimeMachine.plist).
	tmPath := "/Library/Preferences/com.apple.TimeMachine.plist"
	if tmDict, err := c.Host.ReadPlist(tmPath); err == nil {
		autoBackup, abOK := plistBoolAny(tmDict, "AutoBackup")
		dests, _ := tmDict["Destinations"].([]any)
		tmEnabled := (abOK && autoBackup) || len(dests) > 0
		emit(obsBool(hostID, "macos.storage.timemachine.enabled", tmEnabled, tmPath, cid, now))
		if tmEnabled {
			unenc := 0
			knownAll := len(dests) > 0
			for _, rawDest := range dests {
				dm, ok := rawDest.(map[string]any)
				if !ok {
					knownAll = false
					continue
				}
				state, _ := darwinplat.PlistString(dm, "LastKnownEncryptionState")
				if state == "" {
					knownAll = false
				} else if !strings.EqualFold(state, "Encrypted") {
					unenc++
				}
			}
			if unenc > 0 || knownAll {
				emit(obsInt(hostID, "macos.storage.timemachine.unencrypted_dest_count", unenc, tmPath, cid, now))
			} else {
				emit(obsUnknown(hostID, "macos.storage.timemachine.unencrypted_dest_count", tmPath, cid, "Time Machine destination encryption state not recorded in plist", nil, now))
			}
		} else {
			emit(obsNA(hostID, "macos.storage.timemachine.unencrypted_dest_count", "timemachine_disabled", tmPath, cid, now))
		}
	} else if os.IsNotExist(err) {
		emit(obsBool(hostID, "macos.storage.timemachine.enabled", false, tmPath, cid, now))
		emit(obsNA(hostID, "macos.storage.timemachine.unencrypted_dest_count", "timemachine_disabled", tmPath, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.storage.timemachine.enabled", tmPath, cid, "Time Machine preferences unreadable", err, now))
		emit(obsUnknown(hostID, "macos.storage.timemachine.unencrypted_dest_count", tmPath, cid, "Time Machine preferences unreadable", err, now))
	}

	// External media restrictions (MDM disk mount policy & active /Volumes mount flags).
	mediaDict, mediaSrc, mediaErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.systemuiserver.plist",
		"/Library/Managed Preferences/com.apple.MCX.plist",
	)
	if mediaDict != nil {
		if v, ok := plistBoolAny(mediaDict, "mount-controls"); ok {
			emit(obsBool(hostID, "macos.storage.external_media.automount_restricted", v, mediaSrc, cid, now))
		} else if _, hasMC := mediaDict["mount-controls"]; hasMC {
			emit(obsBool(hostID, "macos.storage.external_media.automount_restricted", true, mediaSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.storage.external_media.automount_restricted", mediaSrc, cid, "external media automount restriction not observed", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.storage.external_media.automount_restricted", mediaSrc, cid, "external media automount policy not observed", mediaErr, now))
	}

	if mounts, err := c.Host.Mounts(); err == nil {
		extCount := 0
		extUnsafe := 0
		for _, m := range mounts {
			if strings.HasPrefix(m.MountPoint, "/Volumes/") && m.MountPoint != "/Volumes/Macintosh HD" {
				extCount++
				if !m.NoExec && !m.ReadOnly {
					extUnsafe++
				}
			}
		}
		if extCount > 0 {
			emit(obsBool(hostID, "macos.storage.external_media.noexec_or_restricted", extUnsafe == 0, "getfsstat:/Volumes", cid, now))
		} else {
			emit(obsNA(hostID, "macos.storage.external_media.noexec_or_restricted", "no_external_volumes_mounted", "getfsstat:/Volumes", cid, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.storage.external_media.noexec_or_restricted", "getfsstat:/Volumes", cid, "mount table unavailable", err, now))
	}

	// Core dumps: prefer live kernel sysctl kern.coredump, falling back to /etc/sysctl.conf.
	sys, sysErr := c.Host.Sysctl()
	if sysErr == nil && sys.CoreDumpKnown {
		emit(obsBool(hostID, "macos.storage.coredump.enabled", sys.CoreDump != 0, "sysctl:kern.coredump", cid, now))
	} else if rawSysctl, err := c.Host.ReadFile("/etc/sysctl.conf", MaxConfigBytes); err == nil {
		foundCore := false
		for _, line := range strings.Split(string(rawSysctl), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "kern.coredump=") {
				val := strings.TrimSpace(strings.TrimPrefix(l, "kern.coredump="))
				emit(obsBool(hostID, "macos.storage.coredump.enabled", val != "0", "/etc/sysctl.conf", cid, now))
				foundCore = true
				break
			}
		}
		if !foundCore {
			emit(obsUnknown(hostID, "macos.storage.coredump.enabled", "/etc/sysctl.conf", cid, "kern.coredump setting not configured in /etc/sysctl.conf", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.storage.coredump.enabled", "/etc/sysctl.conf", cid, "kern.coredump sysctl state not explicitly configured", err, now))
	}

	// Swap encryption: prefer live kernel sysctl vm.swapusage (xsu_encrypted), falling back to virtualMemory.plist.
	if sysErr == nil && sys.SwapKnown {
		emit(obsBool(hostID, "macos.storage.swap.encrypted", sys.SwapEncrypted, "sysctl:vm.swapusage", cid, now))
	} else {
		vmDict, vmSrc, vmErr := readPlistWithManaged(
			c.Host,
			"/Library/Managed Preferences/com.apple.virtualMemory.plist",
			"/Library/Preferences/com.apple.virtualMemory.plist",
		)
		if enc, ok := plistBoolAny(vmDict, "UseEncryptedSwap"); ok {
			emit(obsBool(hostID, "macos.storage.swap.encrypted", enc, vmSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.storage.swap.encrypted", vmSrc, cid, "UseEncryptedSwap preference not explicitly observed", vmErr, now))
		}
	}
	_ = ctx
}

func (c AccountsStoragePrivacyCollector) collectPrivacy(ctx context.Context, hostID, cid string, now time.Time, emit func(domain.Observation)) {
	// TCC databases are SIP/FDA protected; read only via optional NativeInspector
	// when running with Full Disk Access, otherwise emit honest Unknown.
	if ni, ok := nativeInspector(c.Host); ok {
		if tcc, terr := ni.InspectTCCDB(); terr == nil {
			const src = "/Library/Application Support/com.apple.TCC/TCC.db"
			emit(obsInt(hostID, "macos.privacy.tcc.fda_untrusted_count", tcc.FDAUntrusted, src, cid, now))
			emit(obsInt(hostID, "macos.privacy.tcc.accessibility_untrusted_count", tcc.AccessibilityUntrusted, src, cid, now))
			emit(obsInt(hostID, "macos.privacy.tcc.screen_recording_untrusted_count", tcc.ScreenRecordingUntrusted, src, cid, now))
			emit(obsInt(hostID, "macos.privacy.tcc.input_monitoring_untrusted_count", tcc.InputMonitoringUntrusted, src, cid, now))
			emit(obsInt(hostID, "macos.privacy.tcc.automation_untrusted_count", tcc.AutomationUntrusted, src, cid, now))
			emit(obsInt(hostID, "macos.privacy.tcc.av_untrusted_count", tcc.AVUntrusted, src, cid, now))
		} else {
			for _, k := range []string{
				"macos.privacy.tcc.fda_untrusted_count",
				"macos.privacy.tcc.accessibility_untrusted_count",
				"macos.privacy.tcc.screen_recording_untrusted_count",
				"macos.privacy.tcc.input_monitoring_untrusted_count",
				"macos.privacy.tcc.automation_untrusted_count",
				"macos.privacy.tcc.av_untrusted_count",
			} {
				emit(obsUnknown(hostID, k, "/Library/Application Support/com.apple.TCC/TCC.db", cid, "TCC database requires Full Disk Access", terr, now))
			}
		}
	} else {
		for _, k := range []string{
			"macos.privacy.tcc.fda_untrusted_count",
			"macos.privacy.tcc.accessibility_untrusted_count",
			"macos.privacy.tcc.screen_recording_untrusted_count",
			"macos.privacy.tcc.input_monitoring_untrusted_count",
			"macos.privacy.tcc.automation_untrusted_count",
			"macos.privacy.tcc.av_untrusted_count",
		} {
			emit(obsUnknown(hostID, k, "/Library/Application Support/com.apple.TCC/TCC.db", cid, "TCC database is protected by SIP/Full Disk Access and not directly readable", nil, now))
		}
	}

	// Location Services policy.
	locDict, locSrc, locErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.locationd.plist",
		"/var/db/locationd/Library/Preferences/ByHost/com.apple.locationd.plist",
	)
	if v, ok := plistBoolAny(locDict, "LocationServicesEnabled"); ok {
		emit(obsBool(hostID, "macos.privacy.location_services.unmanaged_enabled", v, locSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.privacy.location_services.unmanaged_enabled", locSrc, cid, "LocationServicesEnabled preference unreadable or unmanaged", locErr, now))
	}

	// Diagnostic / analytics sharing (system-wide plist, non-personal).
	diagDict, diagSrc, diagErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.SubmitDiagInfo.plist",
		"/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist",
	)
	if v, ok := plistBoolAny(diagDict, "AutoSubmit"); ok {
		emit(obsBool(hostID, "macos.privacy.analytics.sharing_enabled", v, diagSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.SubmitDiagInfo", "AutoSubmit"); ok {
		emit(obsBool(hostID, "macos.privacy.analytics.sharing_enabled", v, "cfprefs:com.apple.SubmitDiagInfo", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.privacy.analytics.sharing_enabled", diagSrc, cid, "AutoSubmit diagnostic sharing preference not observed", diagErr, now))
	}

	// Siri policy (user, system, and managed preferences).
	siriDict, siriSrc, siriErr := readPlistHierarchy(c.Host, "com.apple.assistant.support")
	if v, ok := plistBoolAny(siriDict, "Assistant Enabled"); ok {
		emit(obsBool(hostID, "macos.privacy.siri.enabled", v, siriSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.assistant.support", "Assistant Enabled"); ok {
		emit(obsBool(hostID, "macos.privacy.siri.enabled", v, "cfprefs:com.apple.assistant.support", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.privacy.siri.enabled", siriSrc, cid, "Siri managed preference not observed", siriErr, now))
	}

	// MDM applicationaccess restrictions: Handoff/Continuity, iCloud Desktop & Documents.
	appAccessDict, aaSrc, aaErr := readPlistHierarchy(c.Host, "com.apple.applicationaccess")
	handoffDict, hoSrc, _ := readPlistHierarchy(c.Host, "com.apple.coreservices.useractivityd")
	if v, ok := plistBoolAny(appAccessDict, "allowActivityContinuation"); ok {
		emit(obsBool(hostID, "macos.privacy.continuity.handoff_enabled", v, aaSrc, cid, now))
	} else if adv, advOK := plistBoolAny(handoffDict, "ActivityAdvertisingAllowed"); advOK {
		recv, recvOK := plistBoolAny(handoffDict, "ActivityReceivingAllowed")
		emit(obsBool(hostID, "macos.privacy.continuity.handoff_enabled", adv || (recvOK && recv), hoSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.privacy.continuity.handoff_enabled", aaSrc, cid, "allowActivityContinuation policy not observed", aaErr, now))
	}
	if v, ok := plistBoolAny(appAccessDict, "allowCloudDesktopAndDocuments"); ok {
		emit(obsBool(hostID, "macos.privacy.icloud.desktop_docs_sync_enabled", v, aaSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.privacy.icloud.desktop_docs_sync_enabled", aaSrc, cid, "allowCloudDesktopAndDocuments policy not observed", aaErr, now))
	}

	// Personalized ads / Spotlight suggestions.
	adDict, adSrc, adErr := readPlistHierarchy(c.Host, "com.apple.AdLib")
	if v, ok := plistBoolAny(adDict, "allowApplePersonalizedAdvertising"); ok {
		emit(obsBool(hostID, "macos.privacy.ads_spotlight_suggestions_enabled", v, adSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.AdLib", "allowApplePersonalizedAdvertising"); ok {
		emit(obsBool(hostID, "macos.privacy.ads_spotlight_suggestions_enabled", v, "cfprefs:com.apple.AdLib", cid, now))
	} else if v, ok := plistBoolAny(appAccessDict, "allowSpotlightInternetResults"); ok {
		emit(obsBool(hostID, "macos.privacy.ads_spotlight_suggestions_enabled", v, aaSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.privacy.ads_spotlight_suggestions_enabled", adSrc, cid, "AdLib/Spotlight suggestion policy not observed", adErr, now))
	}
	_ = ctx
}

func isRootAccountEnabled(dict map[string]any) bool {
	if dict == nil {
		return false
	}
	shells, _ := darwinplat.PlistStringSlice(dict, "shell")
	shellActive := false
	for _, s := range shells {
		s = strings.TrimSpace(s)
		if s != "" && s != "/usr/bin/false" && s != "/sbin/nologin" {
			shellActive = true
		}
	}
	// If authentication_authority contains ShadowHash, root has a password set.
	if auths, ok := darwinplat.PlistStringSlice(dict, "authentication_authority"); ok {
		for _, a := range auths {
			if strings.Contains(a, "ShadowHash") {
				return true
			}
		}
	}
	// Disabled user without ShadowHash auth authority is not enabled even if shell is /bin/sh.
	if _, hasAuth := dict["authentication_authority"]; !hasAuth {
		return false
	}
	return shellActive
}
