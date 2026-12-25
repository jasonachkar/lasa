package darwin

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// V4Collector evaluates all declarative Apple-documented macOS v4 XNU sysctl,
// system/MDM/browser plist preference, and filesystem permission controls
// strictly read-only, offline, zero-subprocess, and respecting SIP/TCC.
type V4Collector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c V4Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-hardening-v4",
		Version:  "1",
		Features: []string{"xnu-sysctl-v4", "plist-policy-v4", "mdm-v4", "browser-v4", "file-mode-v4"},
	}
}

func (c V4Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("darwin-hardening-v4", "read-only declarative macOS v4 sysctl, plist, MDM, browser, and filesystem controls")
	defer collector.Finish(&b)
	if ctx.Err() != nil || c.Host == nil {
		b.Coverage.Inconclusive++
		return b
	}
	at := time.Now().UTC()
	hostID := c.HostID
	if hostID == "" {
		hostID = c.Host.HostID()
	}

	sysInfo, sysErr := c.Host.Sysctl()
	type plistCacheEntry struct {
		dict map[string]any
		err  error
	}
	plistCache := make(map[string]plistCacheEntry)
	readPlistCached := func(p string) plistCacheEntry {
		if ce, ok := plistCache[p]; ok {
			return ce
		}
		if darwinplat.IsPrivacyBlockedPath(p) {
			ce := plistCacheEntry{err: darwinplat.ErrPrivacyBlocked}
			plistCache[p] = ce
			return ce
		}
		d, err := c.Host.ReadPlist(p)
		ce := plistCacheEntry{dict: d, err: err}
		plistCache[p] = ce
		return ce
	}

	emit := func(o domain.Observation) {
		b.Coverage.Attempted++
		if o.State == domain.Observed || o.State == domain.NotApplicable {
			b.Coverage.Successful++
		} else {
			b.Coverage.Inconclusive++
		}
		b.Observations = append(b.Observations, o)
	}

	for _, it := range controlspec.DarwinV4 {
		if ctx.Err() != nil {
			break
		}
		switch it.SourceKind {
		case controlspec.MacSysctl:
			if sysErr != nil {
				emit(obsUnknown(hostID, it.Key, "sysctl:"+it.Target, "darwin-hardening-v4", "sysctl unavailable", sysErr, at))
				continue
			}
			v, ok := sysInfo.IntSysctls[it.Target]
			if !ok {
				emit(obsUnknown(hostID, it.Key, "sysctl:"+it.Target, "darwin-hardening-v4", "sysctl key not exposed on this macOS version", nil, at))
				continue
			}
			emit(obsObserved(hostID, it.Key, strconv.FormatInt(v, 10), "sysctl:"+it.Target, "darwin-hardening-v4", at))

		case controlspec.MacPlist:
			ce := readPlistCached(it.Path)
			if ce.err != nil {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "plist unavailable or protected", ce.err, at))
				continue
			}
			raw, exists := ce.dict[it.Target]
			if !exists {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "preference key not explicitly configured", nil, at))
				continue
			}
			val := formatPlistScalar(raw)
			if val == "" {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "preference value empty or non-scalar", nil, at))
				continue
			}
			emit(obsObserved(hostID, it.Key, val, it.Path, "darwin-hardening-v4", at))

		case controlspec.MacFileMode:
			if darwinplat.IsPrivacyBlockedPath(it.Path) {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "path blocked by privacy policy", darwinplat.ErrPrivacyBlocked, at))
				continue
			}
			st, err := c.Host.Stat(it.Path)
			if err != nil {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "filesystem path unreadable or absent", err, at))
				continue
			}
			maxMode, err := strconv.ParseUint(it.Target, 8, 32)
			if err != nil {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "invalid mode spec", err, at))
				continue
			}
			// Check no unauthorized write bits beyond allowed maxMode; allow sticky bit dirs (01777).
			ok := true
			if maxMode == 0o1777 {
				if st.Mode&0o1000 == 0 {
					ok = false
				}
			} else {
				if strings.HasPrefix(it.Path, "/opt/homebrew") || strings.HasPrefix(it.Path, "/usr/local") || it.Path == "/Applications" {
					// On Homebrew/dev Macs, non-root ownership is standard; verify no world-write (o+w).
					if st.Mode&0o002 != 0 {
						ok = false
					}
				} else {
					if st.UID != 0 || uint64(st.Mode&0o777)&^maxMode != 0 {
						ok = false
					}
				}
			}
			emit(obsBool(hostID, it.Key, ok, it.Path, "darwin-hardening-v4", at))
		}
	}
	return b
}

func formatPlistScalar(v any) string {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return fmt.Sprintf("%g", x)
	case string:
		return strings.TrimSpace(x)
	default:
		return ""
	}
}
