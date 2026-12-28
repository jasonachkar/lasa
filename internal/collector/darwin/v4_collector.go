package darwin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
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
		Version:  "2",
		Features: []string{"xnu-sysctl-v4", "plist-policy-v4", "mdm-v4", "browser-v4", "file-mode-v4", "applicability-v4"},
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
	statCache := make(map[string]bool)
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
	pathExists := func(p string) bool {
		if ok, cached := statCache[p]; cached {
			return ok
		}
		_, err := c.Host.Stat(p)
		ok := err == nil
		statCache[p] = ok
		return ok
	}

	emit := func(o domain.Observation) {
		domain.SanitizeObservation(&o)
		b.Coverage.Attempted++
		if o.State == domain.Observed || o.State == domain.NotApplicable {
			b.Coverage.Successful++
		} else {
			b.Coverage.Inconclusive++
		}
		b.Observations = append(b.Observations, o)
	}

	_, managed, managedErr := mdmEnrollment(c.Host)
	managedKnown := managed || managedErr == nil

	for _, it := range controlspec.DarwinV4 {
		if ctx.Err() != nil {
			break
		}
		switch it.SourceKind {
		case controlspec.MacSysctl:
			emit(emitDarwinSysctl(hostID, it.Key, it.Target, "darwin-hardening-v4", sysInfo, sysErr, at))

		case controlspec.MacPlist:
			// 1. Check verified optional application/service absence before emitting Unknown.
			if reqApp, reason := requiredAppForPlist(it.Path); reqApp != "" && !pathExists(reqApp) {
				emit(obsNA(hostID, it.Key, reason, it.Path, "darwin-hardening-v4", at))
				continue
			}

			// 2. Proper CFPreferences lookup order: Managed Preferences override local /Library/Preferences.
			isManagedPath := strings.HasPrefix(it.Path, "/Library/Managed Preferences/")
			baseName := path.Base(it.Path)
			ce := readPlistCached(it.Path)
			usedPath := it.Path

			if !isManagedPath {
				managedPath := "/Library/Managed Preferences/" + baseName
				if mce := readPlistCached(managedPath); mce.err == nil {
					if _, exists := mce.dict[it.Target]; exists {
						ce = mce
						usedPath = managedPath
					}
				}
			} else if ce.err != nil {
				// MDM-only controls are NotApplicable when no machine-level managed profile exists.
				if strings.HasPrefix(it.ID, "LASA-MACOS-V4-MDM-") {
					switch {
					case !managedKnown:
						emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "MDM enrollment could not be determined", managedErr, at))
					case managed:
						emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "this managed Mac has no profile for the setting", ce.err, at))
					default:
						emit(obsNA(hostID, it.Key, "mdm_profile_not_installed", it.Path, "darwin-hardening-v4", at))
					}
					continue
				}
				// For installed browsers, check unmanaged system preferences before returning Unknown.
				fallback := "/Library/Preferences/" + baseName
				if fce := readPlistCached(fallback); fce.err == nil {
					ce = fce
					usedPath = fallback
				}
			}

			if ce.err != nil {
				// Legacy AFP server removed on modern macOS releases when plist is absent.
				if baseName == "com.apple.AppleFileServer.plist" {
					emit(obsNA(hostID, it.Key, "afp_service_not_configured", it.Path, "darwin-hardening-v4", at))
					continue
				}
				if errors.Is(ce.err, os.ErrNotExist) {
					emit(obsDarwinNotConfigured(hostID, it, it.Path, at))
					continue
				}
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "plist unavailable or protected", ce.err, at))
				continue
			}
			raw, exists := ce.dict[it.Target]
			if !exists {
				emit(obsDarwinNotConfigured(hostID, it, usedPath, at))
				continue
			}
			val := formatPlistScalar(raw)
			if val == "" {
				emit(obsUnknown(hostID, it.Key, usedPath, "darwin-hardening-v4", "preference value empty or non-scalar", nil, at))
				continue
			}
			if domain.IsSensitiveKey(it.Key) || domain.IsSensitiveKey(it.Target) {
				val = domain.PresenceState(val != "")
			}
			emit(obsObserved(hostID, it.Key, val, usedPath, "darwin-hardening-v4", at))

		case controlspec.MacFileMode:
			if darwinplat.IsPrivacyBlockedPath(it.Path) {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "path blocked by privacy policy", darwinplat.ErrPrivacyBlocked, at))
				continue
			}
			st, err := c.Host.Stat(it.Path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
					emit(obsNA(hostID, it.Key, "path_absent", it.Path, "darwin-hardening-v4", at))
					continue
				}
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "filesystem path unreadable or absent", err, at))
				continue
			}
			maxMode, err := strconv.ParseUint(it.Target, 8, 32)
			if err != nil {
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "invalid mode spec", err, at))
				continue
			}
			ok := true
			if maxMode == 0o1777 {
				if st.Mode&0o1000 == 0 {
					ok = false
				}
			} else {
				if strings.HasPrefix(it.Path, "/opt/homebrew") || strings.HasPrefix(it.Path, "/usr/local") || it.Path == "/Applications" {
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

// requiredAppForPlist maps optional third-party app/browser preference domains
// to their canonical installation bundle so absent software emits honest N/A.
func requiredAppForPlist(plistPath string) (string, string) {
	base := strings.ToLower(path.Base(plistPath))
	switch base {
	case "com.microsoft.edge.plist":
		return "/Applications/Microsoft Edge.app", "microsoft_edge_not_installed"
	case "com.google.chrome.plist":
		return "/Applications/Google Chrome.app", "google_chrome_not_installed"
	case "org.mozilla.firefox.plist":
		return "/Applications/Firefox.app", "firefox_not_installed"
	case "com.microsoft.autoupdate2.plist":
		return "/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app", "microsoft_autoupdate_not_installed"
	default:
		return "", ""
	}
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

// obsDarwinNotConfigured reports a preference that is positively absent.
func obsDarwinNotConfigured(hostID string, it controlspec.V4Item, src string, at time.Time) domain.Observation {
	if d, ok := controlspec.Defaults[it.ID]; ok {
		o := obsObserved(hostID, it.Key, d.Value, src, "darwin-hardening-v4", at)
		o.Derived, o.Assurance = true, domain.AssuranceDeclaredConfig
		o.Limitations = []string{controlspec.NotConfiguredDefault + d.Source}
		return o
	}
	o := obsUnknown(hostID, it.Key, src, "darwin-hardening-v4", controlspec.NotConfiguredUnknown, nil, at)
	o.ReasonCode = domain.ReasonNotConfigured
	return o
}
