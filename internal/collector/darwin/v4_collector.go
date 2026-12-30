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
	macOSMajor := parseMacOSMajor(sysInfo.OSProductVersion)
	var powerLoaded bool
	var powerCfg powerConfig
	getPowerCfg := func() powerConfig {
		if !powerLoaded {
			powerCfg = readPowerConfig(c.Host)
			powerLoaded = true
		}
		return powerCfg
	}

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

			isManagedPath := strings.HasPrefix(it.Path, "/Library/Managed Preferences/")
			baseName := path.Base(it.Path)
			domainName := strings.TrimSuffix(baseName, ".plist")

			// 1b. PowerManagement settings live in host-UUID plists with AC/Battery profiles.
			if baseName == "com.apple.PowerManagement.plist" {
				pmKey := it.Target
				switch it.Target {
				case "WOMP":
					pmKey = "Wake On LAN"
				case "HibernateMode":
					pmKey = "Hibernate Mode"
				}
				pc := getPowerCfg()
				var foundVal string
				var foundSrc string
				for _, pf := range pc.files {
					if pf.err != nil || pf.dict == nil {
						continue
					}
					for _, k := range []string{it.Target, pmKey} {
						if raw, ok := pf.dict[k]; ok {
							if s := formatPlistScalar(raw); s != "" {
								foundVal, foundSrc = s, pf.path
								break
							}
						}
					}
					if foundVal != "" {
						break
					}
					for _, pname := range powerProfileNames {
						if pd := profileDict(pf.dict, pname); pd != nil {
							for _, k := range []string{it.Target, pmKey} {
								if raw, ok := pd[k]; ok {
									if s := formatPlistScalar(raw); s != "" {
										foundVal, foundSrc = s, pf.path
										break
									}
								}
							}
						}
						if foundVal != "" {
							break
						}
					}
					if foundVal != "" {
						break
					}
				}
				if foundVal != "" {
					emit(obsObserved(hostID, it.Key, foundVal, foundSrc, "darwin-hardening-v4", at))
					continue
				}
			}

			// 2. Proper CFPreferences lookup order: Managed Preferences override local /Library/Preferences.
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

			// 2b. Safari preferences commonly reside in the sandboxed user container.
			if baseName == "com.apple.Safari.plist" && (ce.err != nil || ce.dict == nil || func() bool { _, ok := ce.dict[it.Target]; return !ok }()) {
				if homes, herr := userHomeDirs(c.Host); herr == nil {
					for _, h := range homes {
						for _, cand := range []string{
							path.Join(h, "Library", "Containers", "com.apple.Safari", "Data", "Library", "Preferences", "com.apple.Safari.plist"),
							path.Join(h, "Library", "Preferences", "com.apple.Safari.plist"),
						} {
							if sce := readPlistCached(cand); sce.err == nil && sce.dict != nil {
								if _, exists := sce.dict[it.Target]; exists {
									ce = sce
									usedPath = cand
									break
								}
							}
						}
						if ce.err == nil && ce.dict != nil {
							if _, exists := ce.dict[it.Target]; exists {
								break
							}
						}
					}
				}
			}

			tryCFPref := func() bool {
				if strings.HasPrefix(it.ID, "LASA-MACOS-V4-MDM-") && !managed {
					return false
				}
				if val, ok := readPrefString(c.Host, domainName, it.Target); ok {
					if domain.IsSensitiveKey(it.Key) || domain.IsSensitiveKey(it.Target) {
						val = domain.PresenceState(val != "")
					}
					emit(obsObserved(hostID, it.Key, val, "cfprefs:"+domainName, "darwin-hardening-v4", at))
					return true
				}
				return false
			}

			if ce.err != nil {
				// Legacy AFP server removed on modern macOS releases when plist is absent.
				if baseName == "com.apple.AppleFileServer.plist" {
					emit(obsNA(hostID, it.Key, "afp_service_not_configured", it.Path, "darwin-hardening-v4", at))
					continue
				}
				// Deprecated OpenBSM auditd is absent by default on macOS 14+.
				if baseName == "com.apple.security.audit.plist" && errors.Is(ce.err, os.ErrNotExist) && !pathExists("/etc/security/audit_control") {
					emit(obsNA(hostID, it.Key, "auditd_not_configured", it.Path, "darwin-hardening-v4", at))
					continue
				}
				if tryCFPref() {
					continue
				}
				if errors.Is(ce.err, os.ErrNotExist) {
					if baseName == "com.apple.alf.plist" {
						o := obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "This macOS version does not store Application Firewall settings in a readable file.", ce.err, at)
						o.ReasonCode = domain.ReasonUnsupportedPlatform
						emit(o)
						continue
					}
					emit(obsDarwinNotConfigured(hostID, it, it.Path, macOSMajor, at))
					continue
				}
				emit(obsUnknown(hostID, it.Key, it.Path, "darwin-hardening-v4", "plist unavailable or protected", ce.err, at))
				continue
			}
			raw, exists := ce.dict[it.Target]
			if !exists {
				if tryCFPref() {
					continue
				}
				emit(obsDarwinNotConfigured(hostID, it, usedPath, macOSMajor, at))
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
// Documented defaults apply only on verified macOS 13+ hosts so empty test
// fixtures (OSProductVersion == "") never receive assumed defaults.
func obsDarwinNotConfigured(hostID string, it controlspec.V4Item, src string, macOSMajor int, at time.Time) domain.Observation {
	if macOSMajor >= 13 {
		if d, ok := controlspec.Defaults[it.ID]; ok {
			o := obsObserved(hostID, it.Key, d.Value, src, "darwin-hardening-v4", at)
			o.Derived, o.Assurance = true, domain.AssuranceDeclaredConfig
			o.Limitations = []string{controlspec.NotConfiguredDefault + d.Source}
			return o
		}
	}
	o := obsUnknown(hostID, it.Key, src, "darwin-hardening-v4", controlspec.NotConfiguredUnknown, nil, at)
	o.ReasonCode = domain.ReasonNotConfigured
	return o
}
