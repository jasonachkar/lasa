// Package desktop assesses Linux workstation and desktop security posture:
// display manager auto-login (GDM3, LightDM, SDDM) and exposed desktop daemons
// (CUPS, Avahi, Bluetooth).
package desktop

import (
	"context"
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
			b.Coverage.Successful++
			if err != nil {
				continue
			}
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
	if dmDetected {
		fact("desktop.display_manager_present", "1", "/etc", domain.Observed)
		fact("desktop.autologin_enabled", bool01(autoLogin), "/etc", domain.Observed)
	}

	exposedDaemons := []string{}
	for _, p := range c.Processes {
		base := strings.ToLower(filepath.Base(p.Executable))
		name := strings.ToLower(p.Name)
		for _, target := range []string{"cupsd", "avahi-daemon", "bluetoothd"} {
			if name == target || base == target {
				exposedDaemons = append(exposedDaemons, target)
			}
		}
	}
	fact("desktop.peripheral_daemons_count", strconv.Itoa(len(exposedDaemons)), "/proc", domain.Observed)
	if len(exposedDaemons) > 0 {
		fact("desktop.peripheral_daemons_list", strings.Join(exposedDaemons, ","), "/proc", domain.Observed)
	}

	return b
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
