package windows

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// V4Collector evaluates all declarative Microsoft-documented Windows v4 GPO and
// security registry policies strictly read-only, with zero subprocess execution.
type V4Collector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c V4Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "windows-hardening-v4",
		Version:  "1",
		Features: []string{"defender-v4", "firewall-v4", "auth-tls-v4", "remote-v4", "storage-v4", "logging-v4", "browser-office-v4"},
	}
}

func (c V4Collector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c V4Collector) Collect(ctx context.Context) domain.Batch {
	b := collector.Begin("windows-hardening-v4", "read-only declarative Windows v4 GPO and registry security policies")
	if c.Provider == nil {
		collector.Finish(&b)
		return b
	}
	at := c.now()
	host := c.HostID

	windowsBuild := readBuild(c.Provider)
	laps := activeLAPSRoot(c.Provider)
	for _, it := range controlspec.WindowsV4 {
		if ctx.Err() != nil {
			break
		}
		src := regSource(it.Root, it.Path, it.Target)
		if officeAbsent(c.Provider, it.Path) {
			recordObs(&b, obsNA(host, it.Key, "office_application_absent", src, "windows-hardening-v4", at))
			continue
		}
		if winplat.IsBlockedRegistryPath(it.Root, it.Path) {
			recordObs(&b, obsUnknown(host, it.Key, src, "windows-hardening-v4", "registry path blocked by security policy", winplat.ErrBlockedRegistryPath, at))
			continue
		}
		path := it.Path
		if path == lapsGroupPolicy {
			path, src = laps, regSource(it.Root, laps, it.Target)
			if it.Target != "BackupDirectory" && lapsDisabled(c.Provider, laps) {
				recordObs(&b, obsNA(host, it.Key, "laps_disabled", src, "windows-hardening-v4", at))
				continue
			}
		}
		v, err := c.Provider.ReadValue(it.Root, path, it.Target)
		if errors.Is(err, winplat.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			// A setting made locally, outside policy, is what Windows applies.
			if local, ok := localPreference[it.ID]; ok {
				v, err = c.Provider.ReadValue(it.Root, local, it.Target)
				src = regSource(it.Root, local, it.Target)
			}
		}
		if errors.Is(err, winplat.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			if unregisteredChannel(c.Provider, it.Root, path) {
				recordObs(&b, obsNA(host, it.Key, "event_channel_not_registered", src, "windows-hardening-v4", at))
				continue
			}
			recordObs(&b, obsNotConfigured(host, it, src, windowsBuild, at))
			continue
		}
		if err != nil {
			recordObs(&b, obsUnknown(host, it.Key, src, "windows-hardening-v4", "policy value not observed", err, at))
			continue
		}
		switch v.Type {
		case winplat.RegDWORD:
			recordObs(&b, obsObserved(host, it.Key, strconv.FormatUint(uint64(v.DWORD), 10), src, "windows-hardening-v4", at))
		case winplat.RegQWORD:
			recordObs(&b, obsObserved(host, it.Key, strconv.FormatUint(v.QWORD, 10), src, "windows-hardening-v4", at))
		default:
			val := strings.TrimSpace(v.StringVal)
			if val == "" {
				recordObs(&b, obsUnknown(host, it.Key, src, "windows-hardening-v4", "registry string value empty", nil, at))
			} else {
				recordObs(&b, obsObserved(host, it.Key, val, src, "windows-hardening-v4", at))
			}
		}
	}
	collector.Finish(&b)
	return b
}

// obsNotConfigured reports a policy value that is positively absent.
func obsNotConfigured(host string, it controlspec.V4Item, src string, build int, at time.Time) domain.Observation {
	if d, ok := controlspec.Defaults[it.ID]; ok && coversBuild(d, build) {
		o := obsObserved(host, it.Key, d.Value, src, "windows-hardening-v4", at)
		o.Derived, o.Assurance = true, domain.AssuranceDeclaredConfig
		o.Limitations = []string{controlspec.NotConfiguredDefault + d.Source}
		return o
	}
	o := obsUnknown(host, it.Key, src, "windows-hardening-v4", controlspec.NotConfiguredUnknown, nil, at)
	o.ReasonCode = domain.ReasonNotConfigured
	return o
}
