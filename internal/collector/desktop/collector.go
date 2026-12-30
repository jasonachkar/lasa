//go:build linux

// Package desktop assesses Linux workstation and desktop security posture:
// display manager auto-login (GDM3, LightDM, SDDM) and exposed desktop daemons
// (CUPS, Avahi, Bluetooth).
package desktop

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

type Collector struct {
	Root      linux.Reader
	Processes []domain.Process
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "desktop",
		Version:  "1",
		Features: []string{"display-manager-autologin", "workstation-services"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("desktop", "read-only Linux desktop display-manager and workstation daemon posture")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}
	at := time.Now().UTC()
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "desktop", st, at))
	}

	dmDetected := false
	autoLogin := false
	dmUnreadable := false
	dmPermDenied := false
	if c.Root != nil {
		paths := []string{
			"etc/gdm3/custom.conf",
			"etc/gdm/custom.conf",
			"etc/lightdm/lightdm.conf",
			"etc/sddm.conf",
		}
		for _, p := range paths {
			b.Coverage.Attempted++
			raw, err := c.Root.Read(p)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					b.Coverage.Successful++
					continue
				}
				b.Coverage.Inconclusive++
				dmUnreadable = true
				if errors.Is(err, os.ErrPermission) {
					dmPermDenied = true
				}
				continue
			}
			b.Coverage.Successful++
			dmDetected = true
			if parseDisplayManagerAutoLogin(p, string(raw)) {
				autoLogin = true
			}
		}
	}
	switch {
	case dmDetected:
		fact("desktop.display_manager_present", "1", "/etc", domain.Observed)
		fact("desktop.autologin_enabled", bool01(autoLogin), "/etc", domain.Observed)
	case c.Root == nil || dmUnreadable:
		o := domain.Fact(c.HostID, "desktop.display_manager_present", "", "/etc", "desktop", domain.Unknown, at)
		if dmPermDenied {
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		} else {
			o.ReasonCode = domain.ReasonMissingEvidence
		}
		b.Observations = append(b.Observations, o)
	default:
		fact("desktop.display_manager_present", "0", "/etc", domain.Observed)
	}

	exposedDaemons := []string{}
	remoteDesktopDaemons := []string{}
	for _, p := range c.Processes {
		base := strings.ToLower(filepath.Base(p.Executable))
		name := strings.ToLower(p.Name)
		for _, target := range []string{"cupsd", "avahi-daemon", "bluetoothd"} {
			if name == target || base == target {
				exposedDaemons = append(exposedDaemons, target)
			}
		}
		for _, rd := range []string{"xrdp", "x11vnc", "xvnc", "vncserver", "gnome-remote-desktop"} {
			if name == rd || base == rd {
				remoteDesktopDaemons = append(remoteDesktopDaemons, rd)
			}
		}
	}
	fact("desktop.peripheral_daemons_count", strconv.Itoa(len(exposedDaemons)), "/proc", domain.Observed)
	if len(exposedDaemons) > 0 {
		fact("desktop.peripheral_daemons_list", strings.Join(exposedDaemons, ","), "/proc", domain.Observed)
	}
	fact("desktop.remote_desktop_daemons_count", strconv.Itoa(len(remoteDesktopDaemons)), "/proc", domain.Observed)
	if len(remoteDesktopDaemons) > 0 {
		fact("desktop.remote_desktop_daemons_list", strings.Join(remoteDesktopDaemons, ","), "/proc", domain.Observed)
	}
	if c.Root != nil {
		// Check local GNOME dconf lock-screen policy if present (lexicographical drop-in order, last assignment wins).
		if names, _, err := c.Root.Names("etc/dconf/db/local.d", 32); err == nil && len(names) > 0 {
			sorted := append([]string(nil), names...)
			sort.Strings(sorted)
			effective := map[string]bool{}
			for _, n := range sorted {
				if strings.HasPrefix(n, ".") {
					continue
				}
				if raw, rerr := c.Root.Read("etc/dconf/db/local.d/" + n); rerr == nil {
					for k, v := range parseDconfPolicyUpdates(string(raw)) {
						effective[k] = v
					}
				}
			}
			fact("desktop.screen_lock_configured", bool01(effective["lock-enabled"]), "/etc/dconf/db/local.d", domain.Observed)
			fact("desktop.automount_disabled", bool01(effective["automount"] && effective["automount-open"]), "/etc/dconf/db/local.d", domain.Observed)
		}
		// Check USBGuard policy presence for removable media protection.
		if _, err := c.Root.Read("etc/usbguard/usbguard-daemon.conf"); err == nil {
			fact("desktop.usbguard_configured", "1", "/etc/usbguard/usbguard-daemon.conf", domain.Observed)
		}
	}

	return b
}

func stripDesktopInlineComment(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
		return ""
	}
	for i := 1; i < len(s); i++ {
		if (s[i] == '#' || s[i] == ';') && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func parseDisplayManagerAutoLogin(path, text string) bool {
	section := ""
	enabled := false
	for _, raw := range strings.Split(text, "\n") {
		s := stripDesktopInlineComment(raw)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			section = strings.ToLower(strings.TrimSpace(s[1 : len(s)-1]))
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch path {
		case "etc/gdm3/custom.conf", "etc/gdm/custom.conf":
			if (section == "" || section == "daemon") && key == "automaticloginenable" {
				enabled = strings.EqualFold(val, "true")
			}
		case "etc/lightdm/lightdm.conf":
			if (section == "" || strings.HasPrefix(section, "seat")) && key == "autologin-user" {
				enabled = val != ""
			}
		case "etc/sddm.conf":
			if section == "autologin" && key == "user" {
				enabled = val != ""
			}
		}
	}
	return enabled
}

func parseDconfPolicyFlags(text string) (lockEnabled, automountOff, automountOpenOff bool) {
	u := parseDconfPolicyUpdates(text)
	return u["lock-enabled"], u["automount"], u["automount-open"]
}

func parseDconfPolicyUpdates(text string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		s := stripDesktopInlineComment(raw)
		if s == "" || strings.HasPrefix(s, "[") {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		switch key {
		case "lock-enabled":
			if val == "true" || val == "false" {
				out[key] = val == "true"
			}
		case "automount", "automount-open":
			if val == "true" || val == "false" {
				out[key] = val == "false"
			}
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
