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
	if c.Root != nil {
		checks := []struct {
			path    string
			pattern string
		}{
			{"etc/gdm3/custom.conf", "automaticloginenable=true"},
			{"etc/gdm/custom.conf", "automaticloginenable=true"},
			{"etc/lightdm/lightdm.conf", "autologin-user="},
			{"etc/sddm.conf", "[autologin]"},
		}
		for _, ch := range checks {
			b.Coverage.Attempted++
			raw, err := c.Root.Read(ch.path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					b.Coverage.Successful++
					continue
				}
				b.Coverage.Inconclusive++
				dmUnreadable = true
				continue
			}
			b.Coverage.Successful++
			dmDetected = true
			for _, line := range strings.Split(string(raw), "\n") {
				s := strings.TrimSpace(line)
				if s == "" || strings.HasPrefix(s, "#") {
					continue
				}
				compact := strings.ReplaceAll(strings.ToLower(s), " ", "")
				if strings.HasPrefix(compact, ch.pattern) {
					if ch.pattern == "autologin-user=" && len(compact) == len(ch.pattern) {
						continue
					}
					autoLogin = true
				}
			}
		}
	}
	switch {
	case dmDetected:
		fact("desktop.display_manager_present", "1", "/etc", domain.Observed)
		fact("desktop.autologin_enabled", bool01(autoLogin), "/etc", domain.Observed)
	case c.Root == nil || dmUnreadable:
		o := domain.Fact(c.HostID, "desktop.display_manager_present", "", "/etc", "desktop", domain.Unknown, at)
		if dmUnreadable {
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
		// Check local GNOME dconf lock-screen policy if present.
		if names, _, err := c.Root.Names("etc/dconf/db/local.d", 32); err == nil && len(names) > 0 {
			lockEnabled := false
			automountDisabled := false
			for _, n := range names {
				if raw, rerr := c.Root.Read("etc/dconf/db/local.d/" + n); rerr == nil {
					low := strings.ToLower(string(raw))
					if strings.Contains(low, "lock-enabled=true") {
						lockEnabled = true
					}
					if strings.Contains(low, "automount=false") && strings.Contains(low, "automount-open=false") {
						automountDisabled = true
					}
				}
			}
			fact("desktop.screen_lock_configured", bool01(lockEnabled), "/etc/dconf/db/local.d", domain.Observed)
			fact("desktop.automount_disabled", bool01(automountDisabled), "/etc/dconf/db/local.d", domain.Observed)
		}
		// Check USBGuard policy presence for removable media protection.
		if _, err := c.Root.Read("etc/usbguard/usbguard-daemon.conf"); err == nil {
			fact("desktop.usbguard_configured", "1", "/etc/usbguard/usbguard-daemon.conf", domain.Observed)
		}
	}

	return b
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
