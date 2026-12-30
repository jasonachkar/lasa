package darwin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// NetworkSharingSSHCollector collects macOS Domains 6, 7, and 8
// (macos-firewall, macos-sharing, macos-ssh) using read-only plist, pf.conf,
// launchd disabled override, and sshd_config parsing with zero subprocesses.
type NetworkSharingSSHCollector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c NetworkSharingSSHCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-network-sharing-ssh",
		Version:  "1",
		Features: []string{"macos-firewall", "macos-sharing", "macos-ssh"},
	}
}

func (c NetworkSharingSSHCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "darwin-network-sharing-ssh"
	b = collector.Begin(cid, "macOS Application Firewall, PF rules, sharing services, and OpenSSH configuration")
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

	procs, partial, procErr := c.Host.Processes(MaxProcesses)
	if partial || procErr != nil {
		b.Coverage.Inconclusive++
	}
	procSet := make(map[string]bool, len(procs))
	procByPID := make(map[int32]darwinplat.ProcessEntry, len(procs))
	for _, p := range procs {
		procSet[strings.ToLower(p.Comm)] = true
		procByPID[p.PID] = p
	}

	c.collectFirewall(&b, ctx, hostID, cid, now, procByPID, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	const disabledSrc = "/var/db/com.apple.xpc.launchd/disabled.plist"
	disabledMap, disabledErr := c.Host.ReadPlist(disabledSrc)

	c.collectSharing(&b, hostID, cid, now, disabledMap, disabledSrc, disabledErr, procSet, procErr == nil && !partial, emit)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	c.collectSSH(&b, hostID, cid, now, disabledMap, disabledSrc, disabledErr, procSet, emit)
	return b
}

func (c NetworkSharingSSHCollector) collectFirewall(b *domain.Batch, ctx context.Context, hostID, cid string, now time.Time, procByPID map[int32]darwinplat.ProcessEntry, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// 1. Application Firewall (ALF): /Library/Preferences/com.apple.alf.plist
	alfDict, alfSrc, alfErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.alf.plist",
		"/Library/Preferences/com.apple.alf.plist",
	)
	if alfDict != nil {
		if gs, ok := darwinplat.PlistInt(alfDict, "globalstate"); ok {
			emit(obsBool(hostID, "macos.firewall.alf.enabled", gs >= 1, alfSrc, cid, now))
			emit(obsBool(hostID, "macos.firewall.alf.block_all_incoming", gs == 2, alfSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.alf.enabled", alfSrc, cid, "globalstate key missing in com.apple.alf.plist", nil, now))
			emit(obsUnknown(hostID, "macos.firewall.alf.block_all_incoming", alfSrc, cid, "globalstate key missing in com.apple.alf.plist", nil, now))
		}
		if stealth, ok := plistBoolAny(alfDict, "stealthenabled"); ok {
			emit(obsBool(hostID, "macos.firewall.alf.stealth_mode", stealth, alfSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.alf.stealth_mode", alfSrc, cid, "stealthenabled key missing in com.apple.alf.plist", nil, now))
		}
		if logging, ok := plistBoolAny(alfDict, "loggingenabled"); ok {
			emit(obsBool(hostID, "macos.firewall.alf.logging_enabled", logging, alfSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.alf.logging_enabled", alfSrc, cid, "loggingenabled key missing in com.apple.alf.plist", nil, now))
		}
		if allowDL, ok := plistBoolAny(alfDict, "allowdownloadsignedenabled"); ok {
			emit(obsBool(hostID, "macos.firewall.alf.allow_downloaded_signed", allowDL, alfSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.alf.allow_downloaded_signed", alfSrc, cid, "allowdownloadsignedenabled key missing", nil, now))
		}
		if allowBuilt, ok := plistBoolAny(alfDict, "allowsignedenabled"); ok {
			emit(obsBool(hostID, "macos.firewall.alf.allow_builtin_signed", allowBuilt, alfSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.alf.allow_builtin_signed", alfSrc, cid, "allowsignedenabled key missing", nil, now))
		}

		// Inspect ALF application exceptions.
		unsignedEx, broadEx := inspectALFExceptions(c.Host, alfDict)
		emit(obsInt(hostID, "macos.firewall.alf.unsigned_exceptions_count", unsignedEx, alfSrc, cid, now))
		emit(obsInt(hostID, "macos.firewall.alf.broad_exceptions_count", broadEx, alfSrc, cid, now))
	} else {
		for _, k := range []string{
			"macos.firewall.alf.enabled",
			"macos.firewall.alf.stealth_mode",
			"macos.firewall.alf.block_all_incoming",
			"macos.firewall.alf.logging_enabled",
			"macos.firewall.alf.allow_downloaded_signed",
			"macos.firewall.alf.allow_builtin_signed",
			"macos.firewall.alf.unsigned_exceptions_count",
			"macos.firewall.alf.broad_exceptions_count",
		} {
			o := obsUnknown(hostID, k, alfSrc, cid, "com.apple.alf.plist unreadable", alfErr, now)
			// Current macOS releases keep no firewall plist; the state is only
			// available from interfaces this read-only collector does not call.
			if errors.Is(alfErr, os.ErrNotExist) {
				o.ReasonCode = domain.ReasonUnsupportedPlatform
				o.Limitations = []string{"This macOS version does not store Application Firewall settings in a readable file."}
			}
			emit(o)
		}
	}

	resetGaps(c.Host)
	// 2. Packet Filter (PF): /etc/pf.conf & /etc/pf.anchors.
	// Runtime PF enablement via optional NativeInspector (/dev/pf probe reports accurate EACCES).
	if ni, ok := nativeInspector(c.Host); ok {
		if pf, perr := ni.PFStatus(); perr == nil {
			emit(obsBool(hostID, "macos.firewall.pf.enabled", pf.Enabled, "/dev/pf", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.pf.enabled", "/dev/pf", cid, "runtime PF enablement requires root access to /dev/pf", perr, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.firewall.pf.enabled", "/dev/pf", cid, "runtime PF enablement requires privileged /dev/pf ioctl", nil, now))
	}

	if pfRaw, err := c.Host.ReadFile("/etc/pf.conf", MaxConfigBytes); err == nil {
		valid, defaultBlock := parsePFConf(string(pfRaw))
		emit(obsBool(hostID, "macos.firewall.pf.config_valid", valid, "/etc/pf.conf", cid, now))
		emit(obsBool(hostID, "macos.firewall.pf.default_inbound_block", defaultBlock, "/etc/pf.conf", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.firewall.pf.config_valid", "/etc/pf.conf", cid, "/etc/pf.conf unreadable", err, now))
		emit(obsUnknown(hostID, "macos.firewall.pf.default_inbound_block", "/etc/pf.conf", cid, "/etc/pf.conf unreadable", err, now))
	}

	if anchors, _, err := c.Host.ReadDir("/etc/pf.anchors", 128); err == nil {
		unsafeAnchors := 0
		for _, name := range anchors {
			if strings.HasPrefix(name, ".") {
				continue
			}
			ap := path.Join("/etc/pf.anchors", name)
			if raw, rerr := c.Host.ReadFile(ap, MaxConfigBytes); rerr == nil {
				if hasUnsafePFRule(string(raw)) {
					unsafeAnchors++
				}
			}
		}
		emit(obsInt(hostID, "macos.firewall.pf.unsafe_anchor_count", unsafeAnchors, "/etc/pf.anchors", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.firewall.pf.unsafe_anchor_count", "/etc/pf.anchors", cid, "/etc/pf.anchors unreadable", err, now))
	}

	// Non-loopback listening socket enumeration via native XNU pcblist_n sysctl.
	if socks, sockTrunc, sockErr := c.Host.ListSockets(MaxSockets); sockErr == nil {
		if sockTrunc {
			b.Coverage.Skipped++
		}
		exposedNonLoopback := 0
		// XNU can return several records for the same owner and endpoint
		// (for example, a multicast socket bound on several interfaces).
		seen := make(map[string]struct{}, len(socks))
		for _, s := range socks {
			if s.State != "LISTEN" || s.LocalPort == 0 {
				continue
			}
			sockID := domain.Hash(hostID, "darwin-sock", s.Proto, s.LocalAddr, strconv.Itoa(int(s.LocalPort)), strconv.Itoa(int(s.PID)))
			if _, exists := seen[sockID]; exists {
				continue
			}
			seen[sockID] = struct{}{}
			isLoop := darwinplat.IsLoopbackAddr(s.LocalAddr)
			exposure := domain.Local
			if !isLoop {
				exposure = domain.Potential
				// Exclude standard local-link discovery ports (mDNS 5353, SSDP 1900, DHCP 68)
				// when counting unexpected exposed listeners.
				if s.LocalPort != 5353 && s.LocalPort != 1900 && s.LocalPort != 68 {
					exposedNonLoopback++
				}
			}
			var owners []string
			if p, ok := procByPID[s.PID]; ok && s.PID > 0 {
				ownerID := domain.Hash(hostID, "darwin-proc", strconv.Itoa(int(p.PID)), p.Comm, strconv.FormatInt(p.StartTime.UnixNano(), 10))
				owners = []string{ownerID}
			}
			family := "ipv4"
			if strings.HasSuffix(s.Proto, "6") || strings.Contains(s.LocalAddr, ":") {
				family = "ipv6"
			}
			ds := domain.Socket{
				ID:       sockID,
				Protocol: s.Proto,
				Family:   family,
				Address:  s.LocalAddr,
				Port:     s.LocalPort,
				State:    s.State,
				Owners:   owners,
				Exposure: exposure,
			}
			b.Sockets = append(b.Sockets, ds)
			b.Observations = append(b.Observations, obsObserved(sockID, "socket.endpoint", fmt.Sprintf("%s %s:%d", s.Proto, s.LocalAddr, s.LocalPort), "sysctl:pcblist_n", cid, now))
		}
		if sockTrunc {
			emit(obsUnknown(hostID, "macos.firewall.exposed_non_loopback_count", "sysctl:pcblist_n", cid, "", errEnumerationLimit, now))
		} else {
			emit(obsInt(hostID, "macos.firewall.exposed_non_loopback_count", exposedNonLoopback, "sysctl:pcblist_n", cid, now))
		}

		// Collect local network interfaces when socket telemetry is live.
		if ifaces, ierr := net.Interfaces(); ierr == nil {
			for _, ifc := range ifaces {
				var addrs []string
				if rawAddrs, aerr := ifc.Addrs(); aerr == nil {
					for _, a := range rawAddrs {
						addrs = append(addrs, a.String())
					}
				}
				b.Interfaces = append(b.Interfaces, domain.Interface{
					ID:        domain.Hash(hostID, "darwin-iface", ifc.Name),
					Name:      ifc.Name,
					Index:     ifc.Index,
					Addresses: addrs,
					Flags:     ifc.Flags.String(),
				})
			}
		}
	} else {
		emit(obsUnknown(hostID, "macos.firewall.exposed_non_loopback_count", "sysctl:pcblist_n", cid, "socket table inspection unavailable", sockErr, now))
	}

	resetGaps(c.Host)
	// 3. Bonjour / mDNSResponder multicast advertising.
	mdnsDict, mdnsSrc, mdnsErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.mDNSResponder.plist",
		"/Library/Preferences/com.apple.mDNSResponder.plist",
	)
	if noMcast, ok := plistBoolAny(mdnsDict, "NoMulticastAdvertisements"); ok {
		emit(obsBool(hostID, "macos.firewall.bonjour.advertising_disabled", noMcast, mdnsSrc, cid, now))
	} else {
		// If mDNSResponder is actively listening on UDP 5353 and NoMulticastAdvertisements
		// is not configured, Bonjour multicast advertising is active (false = honest FAIL).
		mdnsActive := false
		for _, ds := range b.Sockets {
			if ds.Port == 5353 && strings.HasPrefix(ds.Protocol, "udp") {
				mdnsActive = true
				break
			}
		}
		if mdnsActive {
			emit(obsBool(hostID, "macos.firewall.bonjour.advertising_disabled", false, "sysctl:pcblist_n(udp:5353)", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.firewall.bonjour.advertising_disabled", mdnsSrc, cid, "NoMulticastAdvertisements not explicitly configured", mdnsErr, now))
		}
	}
	_ = ctx
}

func (c NetworkSharingSSHCollector) collectSharing(
	b *domain.Batch,
	hostID, cid string,
	now time.Time,
	disabledMap map[string]any,
	disabledSrc string,
	disabledErr error,
	procSet map[string]bool,
	completeProcesses bool,
	emit func(domain.Observation),
) {
	launchdServiceEnabled := func(label, procName string) (bool, bool, string) {
		if procName != "" && procSet[strings.ToLower(procName)] {
			return true, true, "sysctl:kern.proc.all"
		}
		if disabledMap != nil && completeProcesses {
			if dis, ok := plistBoolAny(disabledMap, label); ok {
				return !dis, true, disabledSrc
			}
			// On macOS, Apple sharing daemons ship with Disabled=true in /System/Library/LaunchDaemons
			// and only become enabled when disabled.plist explicitly sets label=false.
			return false, true, disabledSrc
		}
		return false, false, disabledSrc
	}

	recordSharingSvc := func(name, label string, enabled bool, src string, key string) {
		emit(obsBool(hostID, key, enabled, src, cid, now))
		if enabled {
			svc := domain.Service{
				ID:            domain.Hash(hostID, "darwin-sharing", label),
				Name:          name,
				Configuration: src,
				Source:        "darwin-sharing",
			}
			b.Services = append(b.Services, svc)
			b.Observations = append(b.Observations, obsObserved(svc.ID, "darwin.sharing.exposed", name, src, cid, now))
		}
	}

	if en, ok, src := launchdServiceEnabled("com.apple.screensharing", "screensharingd"); ok {
		recordSharingSvc("Screen Sharing", "com.apple.screensharing", en, src, "macos.sharing.screen_sharing_enabled")
	} else {
		emit(obsUnknown(hostID, "macos.sharing.screen_sharing_enabled", disabledSrc, cid, "launchd disabled overrides unreadable", disabledErr, now))
	}

	// Remote Management (ARD): /Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd
	ardFlag := "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"
	if _, err := c.Host.Stat(ardFlag); err == nil {
		recordSharingSvc("Remote Management (ARD)", "com.apple.RemoteManagement", true, ardFlag, "macos.sharing.remote_management_enabled")
	} else if errors.Is(err, os.ErrNotExist) && completeProcesses {
		if procSet["ardagent"] {
			recordSharingSvc("Remote Management (ARD)", "com.apple.RemoteManagement", true, "sysctl:kern.proc.all", "macos.sharing.remote_management_enabled")
		} else {
			emit(obsBool(hostID, "macos.sharing.remote_management_enabled", false, ardFlag, cid, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.sharing.remote_management_enabled", ardFlag, cid, "RemoteManagement launchd flag inaccessible", err, now))
	}

	resetGaps(c.Host)
	// File Sharing (SMB).
	smbEnabled := false
	smbStateKnown := false
	if en, ok, src := launchdServiceEnabled("com.apple.smbd", "smbd"); ok {
		smbEnabled = en
		smbStateKnown = true
		recordSharingSvc("File Sharing (SMB)", "com.apple.smbd", en, src, "macos.sharing.file_sharing_enabled")
	} else {
		emit(obsUnknown(hostID, "macos.sharing.file_sharing_enabled", disabledSrc, cid, "launchd disabled overrides unreadable", disabledErr, now))
	}

	resetGaps(c.Host)
	// SMB signing (/etc/nsmb.conf or com.apple.smb.server.plist).
	smbSigningSet := false
	if raw, err := c.Host.ReadFile("/etc/nsmb.conf", MaxConfigBytes); err == nil {
		if req, ok := parseNSMBSigningRequired(string(raw)); ok {
			emit(obsBool(hostID, "macos.sharing.smb_signing_required", req, "/etc/nsmb.conf", cid, now))
			smbSigningSet = true
		}
	}
	if !smbSigningSet {
		smbDict, smbSrc, smbErr := readPlistWithManaged(c.Host, "/Library/Managed Preferences/com.apple.smb.server.plist", "/Library/Preferences/SystemConfiguration/com.apple.smb.server.plist")
		if v, ok := plistBoolAny(smbDict, "SigningRequired"); ok {
			emit(obsBool(hostID, "macos.sharing.smb_signing_required", v, smbSrc, cid, now))
		} else if smbStateKnown && !smbEnabled {
			emit(obsNA(hostID, "macos.sharing.smb_signing_required", "smb_disabled", smbSrc, cid, now))
		} else if completeProcesses && !procSet["smbd"] && smbDict != nil {
			emit(obsNA(hostID, "macos.sharing.smb_signing_required", "smb_inactive", smbSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.sharing.smb_signing_required", smbSrc, cid, "SMB signing_required setting not explicitly observed", smbErr, now))
		}
	}

	resetGaps(c.Host)
	// Printer sharing (/etc/cups/cupsd.conf).
	if cupsRaw, err := c.Host.ReadFile("/etc/cups/cupsd.conf", MaxConfigBytes); err == nil {
		browsing := parseCUPSBrowsing(string(cupsRaw))
		emit(obsBool(hostID, "macos.sharing.printer_sharing_enabled", browsing, "/etc/cups/cupsd.conf", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.printer_sharing_enabled", "/etc/cups/cupsd.conf", cid, "/etc/cups/cupsd.conf unreadable", err, now))
	}

	resetGaps(c.Host)
	// Internet sharing.
	if en, ok, src := launchdServiceEnabled("com.apple.InternetSharing", "bootpd"); ok {
		emit(obsBool(hostID, "macos.sharing.internet_sharing_enabled", en, src, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.internet_sharing_enabled", disabledSrc, cid, "Internet Sharing state unreadable", disabledErr, now))
	}

	resetGaps(c.Host)
	// Content caching.
	if en, ok, src := launchdServiceEnabled("com.apple.AssetCache", "AssetCache"); ok {
		emit(obsBool(hostID, "macos.sharing.content_caching_enabled", en, src, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.content_caching_enabled", disabledSrc, cid, "Content Caching state unreadable", disabledErr, now))
	}

	resetGaps(c.Host)
	// Media sharing.
	msDict, msSrc, msErr := readPlistHierarchy(c.Host, "com.apple.amp.mediasharingd")
	if v, ok := plistBoolAny(msDict, "home-sharing-enabled"); ok {
		emit(obsBool(hostID, "macos.sharing.media_sharing_enabled", v, msSrc, cid, now))
	} else if disabledMap != nil && completeProcesses {
		emit(obsBool(hostID, "macos.sharing.media_sharing_enabled", procSet["mediasharingd"], "sysctl:kern.proc.all", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.media_sharing_enabled", msSrc, cid, "Media Sharing preference not observed", msErr, now))
	}

	resetGaps(c.Host)
	// Bluetooth sharing.
	btDict, btSrc, btErr := readPlistHierarchy(c.Host, "com.apple.Bluetooth", "/Library/Preferences/com.apple.bluetooth.plist")
	if v, ok := plistBoolAny(btDict, "PrefKeyServicesEnabled"); ok {
		emit(obsBool(hostID, "macos.sharing.bluetooth_sharing_enabled", v, btSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.Bluetooth", "PrefKeyServicesEnabled"); ok {
		emit(obsBool(hostID, "macos.sharing.bluetooth_sharing_enabled", v, "cfprefs:com.apple.Bluetooth", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.bluetooth_sharing_enabled", btSrc, cid, "Bluetooth sharing preference not explicitly observed", btErr, now))
	}

	resetGaps(c.Host)
	// AirDrop.
	nbDict, nbSrc, nbErr := readPlistHierarchy(c.Host, "com.apple.NetworkBrowser")
	shDict, shSrc, _ := readPlistHierarchy(c.Host, "com.apple.sharingd")
	if dis, ok := plistBoolAny(nbDict, "DisableAirDrop"); ok && dis {
		emit(obsObserved(hostID, "macos.sharing.airdrop_mode", "off", nbSrc, cid, now))
	} else if mode, ok := darwinplat.PlistString(shDict, "DiscoverableMode"); ok {
		emit(obsObserved(hostID, "macos.sharing.airdrop_mode", normalizeAirDropMode(mode), shSrc, cid, now))
	} else if mode, ok := readPrefString(c.Host, "com.apple.sharingd", "DiscoverableMode"); ok {
		emit(obsObserved(hostID, "macos.sharing.airdrop_mode", normalizeAirDropMode(mode), "cfprefs:com.apple.sharingd", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.airdrop_mode", nbSrc, cid, "AirDrop discoverability mode not explicitly configured", nbErr, now))
	}

	resetGaps(c.Host)
	// AirPlay Receiver.
	apDict, apSrc, apErr := readPlistHierarchy(c.Host, "com.apple.controlcenter", "/Library/Managed Preferences/com.apple.applicationaccess.plist")
	if allowAP, ok := plistBoolAny(apDict, "allowAirPlayIncomingRequests"); ok {
		emit(obsBool(hostID, "macos.sharing.airplay_receiver_enabled", allowAP, apSrc, cid, now))
	} else if en, ok := plistBoolAny(apDict, "AirplayRecieverEnabled"); ok {
		emit(obsBool(hostID, "macos.sharing.airplay_receiver_enabled", en, apSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.airplay_receiver_enabled", apSrc, cid, "AirPlay Receiver policy not explicitly observed", apErr, now))
	}

	resetGaps(c.Host)
	// Remote Apple Events.
	if en, ok, src := launchdServiceEnabled("com.apple.AEServer", "AEServer"); ok {
		emit(obsBool(hostID, "macos.sharing.remote_apple_events_enabled", en, src, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.remote_apple_events_enabled", disabledSrc, cid, "Remote Apple Events state unreadable", disabledErr, now))
	}

	resetGaps(c.Host)
	// Wake on LAN (inspects PowerManagement.plist & UUID plists including top-level AC/Battery Power).
	for _, o := range powerObservations(readPowerConfig(c.Host), hostID, "macos.sharing.wake_on_lan_enabled", "Wake On LAN", cid, now,
		boolSetting, func(a, b int64) bool { return a != 0 && b == 0 }, func(v int64) bool { return v != 0 }) {
		emit(o)
	}

	resetGaps(c.Host)
	// Legacy AFP / DVD sharing.
	if en, ok, src := launchdServiceEnabled("com.apple.AppleFileServer", "AppleFileServer"); ok {
		emit(obsBool(hostID, "macos.sharing.legacy_afp_dvd_enabled", en, src, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.legacy_afp_dvd_enabled", disabledSrc, cid, "Legacy AFP service state unreadable", disabledErr, now))
	}
}

func (c NetworkSharingSSHCollector) collectSSH(
	b *domain.Batch,
	hostID, cid string,
	now time.Time,
	disabledMap map[string]any,
	disabledSrc string,
	disabledErr error,
	procSet map[string]bool,
	emit func(domain.Observation),
) {
	resetGaps(c.Host)
	// 1. Remote Login (sshd) enabled state (also applicability gate for SSH-002..013!).
	sshEnabled := false
	sshStateKnown := false
	sshStateSrc := disabledSrc
	if procSet["sshd"] {
		sshEnabled = true
		sshStateKnown = true
		sshStateSrc = "sysctl:kern.proc.all"
	} else if disabledMap != nil {
		sshStateKnown = true
		if dis, ok := plistBoolAny(disabledMap, "com.openssh.sshd"); ok {
			sshEnabled = !dis
		} else {
			sshEnabled = false
		}
	}
	if sshStateKnown {
		emit(obsBool(hostID, "macos.ssh.remote_login_enabled", sshEnabled, sshStateSrc, cid, now))
		if sshEnabled {
			svc := domain.Service{
				ID:            domain.Hash(hostID, "darwin-sharing", "com.openssh.sshd"),
				Name:          "Remote Login (SSH)",
				Configuration: "/etc/ssh/sshd_config",
				Source:        "darwin-sharing",
			}
			b.Services = append(b.Services, svc)
			b.Observations = append(b.Observations, obsObserved(svc.ID, "darwin.sharing.exposed", "ssh", sshStateSrc, cid, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.ssh.remote_login_enabled", disabledSrc, cid, "Remote Login launchd state unreadable", disabledErr, now))
	}

	resetGaps(c.Host)
	// 2. Parse /etc/ssh/sshd_config + /etc/ssh/sshd_config.d/* (first-match-wins).
	opts := map[string]string{}
	configRead := false
	if st, err := c.Host.Stat("/etc/ssh/sshd_config"); err == nil {
		df := toDomainFile(hostID, "service_config", st)
		b.Files = append(b.Files, df)
		b.Observations = append(b.Observations, fileMetadataObs(df, cid, now))
	}
	if raw, err := c.Host.ReadFile("/etc/ssh/sshd_config", MaxConfigBytes); err == nil {
		configRead = true
		parseSSHDConfig(string(raw), opts)
	}
	if entries, _, err := c.Host.ReadDir("/etc/ssh/sshd_config.d", 128); err == nil {
		sort.Strings(entries)
		for _, name := range entries {
			if !strings.HasSuffix(name, ".conf") || strings.HasPrefix(name, ".") {
				continue
			}
			p := path.Join("/etc/ssh/sshd_config.d", name)
			if raw, rerr := c.Host.ReadFile(p, MaxConfigBytes); rerr == nil {
				configRead = true
				parseSSHDConfig(string(raw), opts)
			}
		}
	}

	if configRead {
		valOr := func(k, def string) string {
			if v, ok := opts[k]; ok && v != "" {
				return v
			}
			return def
		}
		emit(obsObserved(hostID, "macos.ssh.permit_root_login", strings.ToLower(valOr("permitrootlogin", "prohibit-password")), "/etc/ssh/sshd_config", cid, now))
		emit(obsObserved(hostID, "macos.ssh.password_authentication", strings.ToLower(valOr("passwordauthentication", "yes")), "/etc/ssh/sshd_config", cid, now))
		emit(obsObserved(hostID, "macos.ssh.permit_empty_passwords", strings.ToLower(valOr("permitemptypasswords", "no")), "/etc/ssh/sshd_config", cid, now))

		kbd := opts["kbdinteractiveauthentication"]
		if kbd == "" {
			kbd = opts["challengeresponseauthentication"]
		}
		if kbd == "" {
			kbd = "yes" // OpenSSH default on macOS
		}
		emit(obsObserved(hostID, "macos.ssh.kbd_interactive_auth", strings.ToLower(kbd), "/etc/ssh/sshd_config", cid, now))

		allowList := opts["allowusers"] != "" || opts["allowgroups"] != ""
		emit(obsBool(hostID, "macos.ssh.allow_list_configured", allowList, "/etc/ssh/sshd_config", cid, now))

		if cai, err := strconv.Atoi(valOr("clientaliveinterval", "0")); err == nil {
			emit(obsInt(hostID, "macos.ssh.client_alive_interval", cai, "/etc/ssh/sshd_config", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.ssh.client_alive_interval", "/etc/ssh/sshd_config", cid, "invalid ClientAliveInterval value", err, now))
		}
		if cac, err := strconv.Atoi(valOr("clientalivecountmax", "3")); err == nil {
			emit(obsInt(hostID, "macos.ssh.client_alive_count_max", cac, "/etc/ssh/sshd_config", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.ssh.client_alive_count_max", "/etc/ssh/sshd_config", cid, "invalid ClientAliveCountMax value", err, now))
		}

		weakCrypto := countWeakSSHCrypto(opts["ciphers"], opts["macs"], opts["kexalgorithms"])
		emit(obsInt(hostID, "macos.ssh.weak_crypto_count", weakCrypto, "/etc/ssh/sshd_config", cid, now))

		emit(obsObserved(hostID, "macos.ssh.x11_forwarding", strings.ToLower(valOr("x11forwarding", "no")), "/etc/ssh/sshd_config", cid, now))
		tcpFwd := strings.ToLower(valOr("allowtcpforwarding", "yes"))
		emit(obsBool(hostID, "macos.ssh.tcp_forwarding_disabled", tcpFwd == "no", "/etc/ssh/sshd_config", cid, now))

		if mat, err := strconv.Atoi(valOr("maxauthtries", "6")); err == nil {
			emit(obsInt(hostID, "macos.ssh.max_auth_tries", mat, "/etc/ssh/sshd_config", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.ssh.max_auth_tries", "/etc/ssh/sshd_config", cid, "invalid MaxAuthTries value", err, now))
		}
	} else {
		for _, k := range []string{
			"macos.ssh.permit_root_login",
			"macos.ssh.password_authentication",
			"macos.ssh.permit_empty_passwords",
			"macos.ssh.kbd_interactive_auth",
			"macos.ssh.allow_list_configured",
			"macos.ssh.client_alive_interval",
			"macos.ssh.client_alive_count_max",
			"macos.ssh.weak_crypto_count",
			"macos.ssh.x11_forwarding",
			"macos.ssh.tcp_forwarding_disabled",
			"macos.ssh.max_auth_tries",
		} {
			emit(obsUnknown(hostID, k, "/etc/ssh/sshd_config", cid, "/etc/ssh/sshd_config unreadable", nil, now))
		}
	}

	resetGaps(c.Host)
	// 3. SSH host private key permissions (/etc/ssh/ssh_host_*_key).
	if entries, _, err := c.Host.ReadDir("/etc/ssh", 128); err == nil {
		issues := 0
		for _, name := range entries {
			if strings.HasPrefix(name, "ssh_host_") && strings.HasSuffix(name, "_key") {
				kp := path.Join("/etc/ssh", name)
				if st, serr := c.Host.Stat(kp); serr == nil {
					if st.UID != 0 || (st.Mode&0o077) != 0 {
						issues++
					}
				}
			}
		}
		emit(obsInt(hostID, "macos.ssh.host_key_perm_issues", issues, "/etc/ssh", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.ssh.host_key_perm_issues", "/etc/ssh", cid, "/etc/ssh directory unreadable", err, now))
	}

	resetGaps(c.Host)
	// 4. User authorized_keys permissions (/Users/*/.ssh/authorized_keys).
	if homes, err := userHomeDirs(c.Host); err == nil {
		issues := 0
		inaccessible := 0
		for _, h := range homes {
			ak := path.Join(h, ".ssh", "authorized_keys")
			st, serr := c.Host.Stat(ak)
			if serr != nil {
				if errors.Is(serr, os.ErrPermission) {
					inaccessible++
				}
				continue
			}
			df := toDomainFile(hostID, "authorized_keys", st)
			b.Files = append(b.Files, df)
			b.Observations = append(b.Observations, fileMetadataObs(df, cid, now))
			if (st.Mode & 0o022) != 0 {
				issues++
			}
		}
		if issues > 0 || inaccessible == 0 {
			emit(obsInt(hostID, "macos.ssh.authorized_keys_perm_issues", issues, "/Users/*/.ssh/authorized_keys", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.ssh.authorized_keys_perm_issues", "/Users/*/.ssh/authorized_keys", cid, "one or more user ~/.ssh/authorized_keys files were inaccessible", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.ssh.authorized_keys_perm_issues", "/Users", cid, "/Users directory unreadable", err, now))
	}
}

func inspectALFExceptions(host darwinplat.HostReader, alfDict map[string]any) (unsignedCount, broadCount int) {
	if apps, ok := alfDict["applications"].([]any); ok {
		for _, item := range apps {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			state, _ := darwinplat.PlistInt(m, "state")
			if state != 0 {
				// state == 0 means allow incoming; state == 2 means block.
				continue
			}
			bundleID, _ := darwinplat.PlistString(m, "bundleid")
			aliasPath, _ := darwinplat.PlistString(m, "path")
			if bundleID == "" && aliasPath == "" {
				broadCount++
				continue
			}
			if aliasPath != "" {
				if info, err := host.InspectMachO(aliasPath); err == nil {
					if !info.HasCodeSignature || info.CodeSignature.AdHoc {
						unsignedCount++
					}
				}
			}
		}
	}
	if excs, ok := alfDict["exceptions"].([]any); ok {
		for _, item := range excs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p, _ := darwinplat.PlistString(m, "path")
			if p == "" || p == "*" || p == "/" {
				broadCount++
			}
		}
	}
	return unsignedCount, broadCount
}

func parseNSMBSigningRequired(content string) (required bool, found bool) {
	inGlobal := true
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(stripInlineHashComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			inGlobal = sec == "default"
			continue
		}
		if !inGlobal {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "signing_required") {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(v))
		return val == "yes" || val == "true" || val == "1", true
	}
	return false, false
}

func pfRuleTokens(raw string) []string {
	line := stripInlineHashComment(raw)
	return strings.Fields(strings.ToLower(line))
}

func isUnscopedPFBlockAll(tokens []string) bool {
	if len(tokens) < 2 || tokens[0] != "block" {
		return false
	}
	i := 1
	if i < len(tokens) && (tokens[i] == "drop" || tokens[i] == "return") {
		i++
	}
	if i < len(tokens) && tokens[i] == "in" {
		i++
	}
	if i >= len(tokens) || tokens[i] != "all" {
		return false
	}
	// Reject rules scoped to a specific subnet, interface, protocol, or port.
	for _, rest := range tokens[i+1:] {
		switch rest {
		case "from", "to", "on", "proto", "port":
			return false
		}
	}
	return true
}

func parsePFConf(content string) (valid bool, defaultBlock bool) {
	lines := strings.Split(content, "\n")
	nonEmpty := 0
	for _, raw := range lines {
		tokens := pfRuleTokens(raw)
		if len(tokens) == 0 {
			continue
		}
		nonEmpty++
		if isUnscopedPFBlockAll(tokens) {
			defaultBlock = true
		}
	}
	return nonEmpty > 0, defaultBlock
}

func hasUnsafePFRule(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		tokens := pfRuleTokens(raw)
		if len(tokens) < 2 || tokens[0] != "pass" {
			continue
		}
		i := 1
		if i < len(tokens) && tokens[i] == "in" {
			i++
		}
		if i < len(tokens) && tokens[i] == "quick" {
			i++
		}
		if i < len(tokens) && tokens[i] == "all" {
			scoped := false
			for _, rest := range tokens[i+1:] {
				switch rest {
				case "from", "to", "on", "proto", "port":
					scoped = true
				}
			}
			if !scoped {
				return true
			}
		}
	}
	return false
}

func parseCUPSBrowsing(content string) bool {
	browsing := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(stripInlineHashComment(raw))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Browsing") {
			val, _, _ := strings.Cut(fields[1], "#")
			browsing = strings.EqualFold(val, "On") || strings.EqualFold(val, "Yes")
		}
	}
	return browsing
}

func normalizeAirDropMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off", "disabled", "none":
		return "off"
	case "contacts only", "contacts_only":
		return "contacts_only"
	case "everyone":
		return "everyone"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func parseSSHDConfig(content string, opts map[string]string) {
	inMatch := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(stripInlineHashComment(raw))
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t=")
		if sep <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:sep]))
		val := strings.TrimSpace(line[sep:])
		if strings.HasPrefix(val, "=") {
			val = strings.TrimSpace(val[1:])
		}
		if key == "" || val == "" {
			continue
		}
		if key == "match" {
			inMatch = true
			continue
		}
		if inMatch {
			continue
		}
		if _, exists := opts[key]; !exists {
			opts[key] = strings.Join(strings.Fields(val), " ")
		}
	}
}

func countWeakSSHCrypto(ciphers, macs, kex string) int {
	weak := 0
	checkList := func(raw string, badTokens []string) {
		if raw == "" {
			return
		}
		for _, alg := range strings.Split(raw, ",") {
			a := strings.ToLower(strings.TrimSpace(alg))
			for _, bad := range badTokens {
				if strings.Contains(a, bad) {
					weak++
					break
				}
			}
		}
	}
	checkList(ciphers, []string{"cbc", "arcfour", "3des", "blowfish", "cast128"})
	checkList(macs, []string{"md5", "hmac-sha1", "96"})
	checkList(kex, []string{"group1-sha1", "group14-sha1", "group-exchange-sha1"})
	return weak
}
