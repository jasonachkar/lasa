package darwin

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// Power settings are configured per power source. A compliant profile must
// never hide a noncompliant one, so each profile is resolved separately and
// keeps the file that decided it.

const (
	managedPowerPlist = "/Library/Managed Preferences/com.apple.PowerManagement.plist"
	allPowerProfile   = "All power sources"
)

var powerProfileNames = []string{"AC Power", "Battery Power", "UPS Power"}

type powerFile struct {
	path    string
	managed bool
	dict    map[string]any
	err     error // unreadable or unparsable; a missing file is not recorded
}

type powerConfig struct {
	files    []powerFile
	profiles []string
}

type powerValue struct {
	profile  string
	value    int64
	ok       bool
	managed  bool
	source   string
	reason   domain.ReasonCode
	detail   string
	conflict []string // "source=value" for disagreeing local files
}

func readPowerConfig(host darwinplat.HostReader) powerConfig {
	var cfg powerConfig
	var paths []string
	entries, truncated, err := host.ReadDir("/Library/Preferences", 512)
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		cfg.files = append(cfg.files, powerFile{path: "/Library/Preferences", err: err})
	case truncated:
		cfg.files = append(cfg.files, powerFile{path: "/Library/Preferences", err: errEnumerationLimit})
	}
	for _, name := range entries {
		if strings.HasPrefix(name, "com.apple.PowerManagement.") && strings.HasSuffix(name, ".plist") && name != "com.apple.PowerManagement.plist" {
			paths = append(paths, path.Join("/Library/Preferences", name))
		}
	}
	slices.Sort(paths)
	paths = append(paths,
		"/Library/Preferences/com.apple.PowerManagement.plist",
		"/Library/Preferences/SystemConfiguration/com.apple.PowerManagement.plist",
		managedPowerPlist,
	)
	seen := map[string]bool{}
	for _, p := range paths {
		d, err := host.ReadPlist(p)
		if errors.Is(err, os.ErrNotExist) || (err == nil && d == nil) {
			continue
		}
		cfg.files = append(cfg.files, powerFile{path: p, managed: p == managedPowerPlist, dict: d, err: err})
		for _, name := range powerProfileNames {
			if profileDict(d, name) != nil {
				seen[name] = true
			}
		}
	}
	for _, name := range powerProfileNames {
		if seen[name] {
			cfg.profiles = append(cfg.profiles, name)
		}
	}
	if len(cfg.profiles) == 0 {
		cfg.profiles = []string{allPowerProfile}
	}
	return cfg
}

func profileDict(d map[string]any, profile string) map[string]any {
	if m, ok := darwinplat.PlistDict(d, profile); ok {
		return m
	}
	if custom, ok := darwinplat.PlistDict(d, "Custom Profile"); ok {
		if m, ok := darwinplat.PlistDict(custom, profile); ok {
			return m
		}
	}
	return nil
}

func powerInt(d map[string]any, key string) (int64, bool) {
	if v, ok := darwinplat.PlistInt(d, key); ok {
		return v, true
	}
	if v, ok := plistBoolAny(d, key); ok {
		if v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

// lookup returns the value one file declares for a profile. A profile entry
// wins over a top-level entry in the same file.
func (f powerFile) lookup(profile, key string) (int64, bool) {
	if m := profileDict(f.dict, profile); m != nil {
		if v, ok := powerInt(m, key); ok {
			return v, true
		}
	}
	return powerInt(f.dict, key)
}

func (c powerConfig) unreadable(managed bool) *powerFile {
	for i := range c.files {
		f := &c.files[i]
		// An unlistable preference directory hides local files, not the
		// fixed managed preference path.
		if f.err != nil && f.managed == managed {
			return f
		}
	}
	return nil
}

func (c powerConfig) defaultSource() string {
	for i := len(c.files) - 1; i >= 0; i-- {
		if c.files[i].err == nil {
			return c.files[i].path
		}
	}
	return "/Library/Preferences/SystemConfiguration/com.apple.PowerManagement.plist"
}

func (c powerConfig) resolve(profile, key string) powerValue {
	out := powerValue{profile: profile, source: c.defaultSource()}
	if f := c.unreadable(true); f != nil {
		return out.unread(f)
	}
	for _, f := range c.files {
		if !f.managed || f.err != nil {
			continue
		}
		if v, ok := f.lookup(profile, key); ok {
			out.value, out.ok, out.managed, out.source = v, true, true, f.path
			return out
		}
	}
	if f := c.unreadable(false); f != nil {
		return out.unread(f)
	}
	var values []string
	distinct := map[int64]bool{}
	for _, f := range c.files {
		if f.managed {
			continue
		}
		if v, ok := f.lookup(profile, key); ok {
			out.value, out.ok, out.source = v, true, f.path
			distinct[v] = true
			values = append(values, f.path+"="+strconv.FormatInt(v, 10))
		}
	}
	switch {
	case len(distinct) > 1:
		out.ok, out.conflict = false, values
		out.reason = domain.ReasonConflictingEvidence
		out.detail = "Local preference files disagree for this profile: " + strings.Join(values, "; ")
	case !out.ok:
		out.reason = domain.ReasonNotConfigured
		out.detail = fmt.Sprintf("%s is not set for this profile in any readable preference file. LASA does not substitute a default.", key)
		if len(c.files) == 0 {
			out.reason = domain.ReasonMissingEvidence
			out.detail = "No power management preference file was found."
		}
	}
	return out
}

func (v powerValue) unread(f *powerFile) powerValue {
	v.ok, v.source = false, f.path
	v.reason = domain.ReasonParseError
	switch {
	case errors.Is(f.err, os.ErrPermission), errors.Is(f.err, darwinplat.ErrPrivacyBlocked):
		v.reason = domain.ReasonPermissionDenied
	case errors.Is(f.err, errEnumerationLimit):
		v.reason = domain.ReasonBudgetExhausted
	}
	v.detail = "A preference source that can override this value could not be read: " + f.path
	return v
}

// powerProfileSlug forms the observation key suffix for one profile.
func powerProfileSlug(profile string) string {
	return strings.ReplaceAll(strings.ToLower(profile), " ", "_")
}

// powerObservations emits one observation per profile plus a host aggregate.
// want converts a raw setting into the normalized observation value, and worse
// reports whether a is a weaker setting than b, so the aggregate is always the
// weakest confirmed profile.
func powerObservations(cfg powerConfig, hostID, obsKey, setting, cid string, now time.Time,
	normalize func(int64) string, worse func(a, b int64) bool, confirmedWeak func(int64) bool) []domain.Observation {
	var out []domain.Observation
	var worst *powerValue
	var gap *powerValue
	for _, profile := range cfg.profiles {
		v := cfg.resolve(profile, setting)
		key := obsKey + ".profile." + powerProfileSlug(profile)
		var o domain.Observation
		if v.ok {
			o = obsObserved(hostID, key, normalize(v.value), v.source, cid, now)
			o.Limitations = []string{profile + " " + setting + "=" + strconv.FormatInt(v.value, 10)}
			if v.managed {
				o.Limitations = append(o.Limitations, "Set by managed preferences, which override local power settings.")
			}
			if worst == nil || worse(v.value, worst.value) {
				worst = &v
			}
		} else {
			o = obsUnknown(hostID, key, v.source, cid, v.detail, nil, now)
			o.ReasonCode = v.reason
			if gap == nil {
				gap = &v
			}
		}
		out = append(out, o)
	}
	var total domain.Observation
	switch {
	case worst != nil && (confirmedWeak(worst.value) || gap == nil):
		total = obsObserved(hostID, obsKey, normalize(worst.value), worst.source, cid, now)
	default:
		total = obsUnknown(hostID, obsKey, gap.source, cid, gap.profile+": "+gap.detail, nil, now)
		total.ReasonCode = gap.reason
	}
	// Without any preference file there is no profile to report on.
	if len(cfg.files) == 0 {
		return []domain.Observation{total}
	}
	for _, o := range out {
		total.Evidence = append(total.Evidence, o.ID)
	}
	return append(out, total)
}

func boolSetting(v int64) string { return strconv.FormatBool(v != 0) }

func invertedBoolSetting(v int64) string { return strconv.FormatBool(v == 0) }
