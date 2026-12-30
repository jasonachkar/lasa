// Package darwin implements strictly read-only, offline-first, zero-subprocess
// native macOS security collectors backed by internal/platform/darwin.HostReader
// and internal/authz/darwin.
package darwin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	darwinauthz "github.com/jasonachkar/lasa/internal/authz/darwin"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

const (
	// MaxConfigBytes caps configuration file reads across macOS collectors.
	MaxConfigBytes int64 = 1 << 20 // 1 MiB
	// MaxLaunchItems bounds launchd plist enumeration per directory.
	MaxLaunchItems = 512
	// MaxAppBundles bounds /Applications bundle inspection.
	MaxAppBundles = 256
	// MaxUsers bounds /Users home directory and dslocal user enumeration.
	MaxUsers = 128
	// MaxReceipts bounds /var/db/receipts package receipt enumeration.
	MaxReceipts = 2048
	// MaxHomebrewPkgs bounds Homebrew Cellar/Caskroom package enumeration.
	MaxHomebrewPkgs = 2048
	// MaxLocalBinInspect bounds Mach-O signature inspection in local bin dirs.
	MaxLocalBinInspect = 1024
	// MaxProcesses bounds KERN_PROC_ALL process enumeration.
	MaxProcesses = 2048
	// MaxSockets bounds XNU pcblist_n socket enumeration.
	MaxSockets = 4096
)

var errSysctlPermission = errors.New("sysctl permission denied")

func emitDarwinSysctl(subject, key, sysKey, collectorID string, sys darwinplat.SysctlInfo, sysErr error, at time.Time) domain.Observation {
	if sysErr == nil {
		if v, ok := sys.IntSysctls[sysKey]; ok {
			return obsObserved(subject, key, strconv.FormatInt(v, 10), "sysctl:"+sysKey, collectorID, at)
		}
		switch sys.IntSysctlErrors[sysKey] {
		case "enoent":
			return obsNA(subject, key, "sysctl_oid_absent", "sysctl:"+sysKey, collectorID, at)
		case "eperm":
			return obsUnknown(subject, key, "sysctl:"+sysKey, collectorID, "sysctl permission denied", errSysctlPermission, at)
		}
	}
	return obsUnknown(subject, key, "sysctl:"+sysKey, collectorID, "sysctl unavailable", sysErr, at)
}

// obsObserved emits an observed canonical macOS observation.
func obsObserved(subject, key, value, source, collectorID string, at time.Time) domain.Observation {
	o := domain.Fact(subject, key, value, source, collectorID, domain.Observed, at)
	o.OSScope = "darwin"
	o.Confidence = "high"
	o.Assurance = domain.AssuranceRuntimeObserved
	return o
}

// obsBool emits an observed boolean canonical macOS observation.
func obsBool(subject, key string, val bool, source, collectorID string, at time.Time) domain.Observation {
	return obsObserved(subject, key, strconv.FormatBool(val), source, collectorID, at)
}

// obsInt emits an observed integer canonical macOS observation.
func obsInt(subject, key string, val int, source, collectorID string, at time.Time) domain.Observation {
	return obsObserved(subject, key, strconv.Itoa(val), source, collectorID, at)
}

var errEnumerationLimit = errors.New("enumeration budget exhausted")

// completeSockets is for claims about the absence or total count of listeners.
// A prefix of the table cannot establish either property.
func completeSockets(host darwinplat.HostReader) ([]darwinplat.SocketEntry, error) {
	sockets, truncated, err := host.ListSockets(MaxSockets)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, errEnumerationLimit
	}
	return sockets, nil
}

// obsUnknown emits an honest Unknown observation when evidence is missing,
// unreadable, or restricted by TCC/permissions/privacy blocklist.
func obsUnknown(subject, key, source, collectorID, reason string, err error, at time.Time) domain.Observation {
	o := domain.Fact(subject, key, "", source, collectorID, domain.Unknown, at)
	o.OSScope = "darwin"
	o.Confidence = "low"
	o.Assurance = domain.AssuranceNone
	if reason != "" {
		o.Limitations = []string{reason}
	}
	if err != nil {
		switch {
		case errors.Is(err, errEnumerationLimit):
			o.ErrorCode = "BUDGET_EXHAUSTED"
			o.ReasonCode = domain.ReasonBudgetExhausted
			o.Limitations = []string{"Enumeration stopped at its limit. Reassess with complete inventory."}
		case errors.Is(err, darwinplat.ErrPrivacyBlocked):
			o.ErrorCode = "PRIVACY_BLOCKED"
			o.ReasonCode = domain.ReasonPermissionDenied
		case errors.Is(err, os.ErrPermission) || errors.Is(err, errSysctlPermission):
			o.ErrorCode = "EACCES"
			o.ReasonCode = domain.ReasonPermissionDenied
		case errors.Is(err, os.ErrNotExist):
			o.ErrorCode = "ENOENT"
			o.ReasonCode = domain.ReasonMissingEvidence
		default:
			o.ErrorCode = "UNAVAILABLE"
			o.ReasonCode = domain.ReasonMissingEvidence
		}
	} else {
		o.ReasonCode = domain.ReasonMissingEvidence
	}
	return o
}

// obsNA emits an explicit NotApplicable observation when a control prerequisite
// is observed as absent (e.g., Intel-only checks on Apple Silicon).
func obsNA(subject, key, value, source, collectorID string, at time.Time) domain.Observation {
	o := domain.Fact(subject, key, value, source, collectorID, domain.NotApplicable, at)
	o.OSScope = "darwin"
	o.Confidence = "high"
	o.ReasonCode = domain.ReasonNotApplicable
	return o
}

// plistBoolAny reads a plist boolean value that may be stored as bool or 0/1 integer.
func plistBoolAny(dict map[string]any, key string) (bool, bool) {
	if dict == nil {
		return false, false
	}
	if b, ok := darwinplat.PlistBool(dict, key); ok {
		return b, true
	}
	if n, ok := darwinplat.PlistInt(dict, key); ok {
		return n != 0, true
	}
	if s, ok := darwinplat.PlistString(dict, key); ok {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "yes", "true", "1", "on":
			return true, true
		case "no", "false", "0", "off":
			return false, true
		}
	}
	return false, false
}

// readPlistWithManaged checks Managed Preferences first, then falls back to
// standard preference paths. Returns the merged dictionary (managed overrides
// local), the primary source path read, and any error if none were readable.
func readPlistWithManaged(host darwinplat.HostReader, managedPath, localPath string) (map[string]any, string, error) {
	var merged map[string]any
	var src string
	var lastErr error

	if localPath != "" {
		if d, err := host.ReadPlist(localPath); err == nil {
			merged = make(map[string]any, len(d))
			for k, v := range d {
				merged[k] = v
			}
			src = localPath
		} else {
			lastErr = err
		}
	}
	if managedPath != "" {
		if d, err := host.ReadPlist(managedPath); err == nil {
			if merged == nil {
				merged = make(map[string]any, len(d))
			}
			for k, v := range d {
				merged[k] = v
			}
			src = managedPath
		} else if lastErr == nil {
			lastErr = err
		}
	}
	if merged != nil {
		return merged, src, nil
	}
	return nil, localPath, lastErr
}

// readPlistHierarchy merges preference plists from lowest to highest precedence:
// user ByHost -> user Preferences -> system Preferences -> Managed Preferences.
// Strictly uses host.ReadPlist so the privacy blocklist and fixture isolation
// are always enforced.
func readPlistHierarchy(host darwinplat.HostReader, domainName string, extraSystemPaths ...string) (map[string]any, string, error) {
	var paths []string
	// User-scoped preferences for the invoking user (never reads other users' homes
	// when running unprivileged, and never reads TCC-protected data).
	if home, err := os.UserHomeDir(); err == nil && home != "" && strings.HasPrefix(home, "/Users/") {
		byHostDir := path.Join(home, "Library", "Preferences", "ByHost")
		prefix := domainName + "."
		if entries, _, derr := host.ReadDir(byHostDir, 256); derr == nil {
			for _, name := range entries {
				if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".plist") {
					paths = append(paths, path.Join(byHostDir, name))
				}
			}
		}
		paths = append(paths, path.Join(home, "Library", "Preferences", domainName+".plist"))
	}
	paths = append(paths, extraSystemPaths...)
	paths = append(paths,
		path.Join("/Library/Preferences", domainName+".plist"),
		path.Join("/Library/Managed Preferences", domainName+".plist"),
	)

	var merged map[string]any
	var src string
	var lastErr error
	for _, p := range paths {
		if p == "" {
			continue
		}
		d, err := host.ReadPlist(p)
		if err == nil && d != nil {
			if merged == nil {
				merged = make(map[string]any, len(d))
			}
			for k, v := range d {
				merged[k] = v
			}
			src = p
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			lastErr = err
		} else if lastErr == nil {
			lastErr = err
		}
	}
	if merged != nil {
		return merged, src, nil
	}
	return nil, path.Join("/Library/Preferences", domainName+".plist"), lastErr
}

// toAuthzFileMeta converts a darwinplat.FileStat into a darwinauthz.FileMeta
// without fabricating missing ACL or SIP state.
func toAuthzFileMeta(st darwinplat.FileStat, sipUnknown bool) darwinauthz.FileMeta {
	meta := darwinauthz.FileMeta{
		Path:            st.Path,
		Device:          st.Device,
		Inode:           st.Inode,
		Mode:            st.Mode & 0o7777,
		UID:             st.UID,
		GID:             st.GID,
		IsDir:           st.IsDir,
		BSDFlags:        st.BSDFlags,
		MountFlags:      st.MountFlags,
		ACLKnown:        st.ACLKnown,
		SIPProtected:    (st.BSDFlags & darwinauthz.FlagSFRestricted) != 0,
		SIPStateUnknown: sipUnknown,
		QuarantineXattr: st.Quarantine,
		SymlinkTarget:   st.SymlinkTarget,
	}
	if st.ACLText != "" {
		if aces, err := darwinauthz.ParseDarwinACLText(st.ACLText); err == nil {
			meta.ACL = aces
			meta.ACLKnown = true
		} else {
			meta.ACLKnown = false
		}
	}
	return meta
}

// ancestorsMeta collects outermost-to-immediate-parent FileMeta entries for p so
// authz/darwin.NonAdminCanModifyPath evaluates parent directory replacement.
func ancestorsMeta(host darwinplat.HostReader, p string, sipUnknown bool) []darwinauthz.FileMeta {
	clean := path.Clean(p)
	var dirs []string
	cur := path.Dir(clean)
	for cur != "." && cur != "" {
		dirs = append(dirs, cur)
		if cur == "/" {
			break
		}
		next := path.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	// Reverse to outermost-first order ("/", "/Library", ...).
	for i, j := 0, len(dirs)-1; i < j; i, j = i+1, j-1 {
		dirs[i], dirs[j] = dirs[j], dirs[i]
	}
	out := make([]darwinauthz.FileMeta, 0, len(dirs))
	for _, d := range dirs {
		st, err := host.Stat(d)
		if err != nil {
			continue
		}
		out = append(out, toAuthzFileMeta(st, sipUnknown))
	}
	return out
}

// toDomainFile creates a deterministic domain.File from a darwinplat.FileStat.
func toDomainFile(hostID, kind string, st darwinplat.FileStat) domain.File {
	clean := path.Clean(st.Path)
	aclState := domain.Unknown
	if st.ACLKnown {
		if st.ACLText != "" {
			aclState = domain.Observed
		} else {
			aclState = domain.NotObserved
		}
	}
	roState := domain.NotObserved
	if (st.MountFlags & darwinauthz.MntReadOnly) != 0 {
		roState = domain.Observed
	}
	return domain.File{
		ID:     domain.Hash(hostID, "darwin-file", clean),
		Path:   clean,
		Inode:  st.Inode,
		Device: st.Device,
		Mode:   st.Mode,
		UID:    st.UID,
		GID:    st.GID,
		OwnerPrincipal: &domain.Principal{
			Scheme: "darwin_uid",
			ID:     strconv.FormatUint(uint64(st.UID), 10),
		},
		ACL:        aclState,
		ReadOnly:   roState,
		Immutable:  (st.BSDFlags & (darwinauthz.FlagSFImmutable | darwinauthz.FlagUFImmutable)) != 0,
		AppendOnly: (st.BSDFlags & (darwinauthz.FlagSFAppend | darwinauthz.FlagUFAppend)) != 0,
		Kind:       kind,
	}
}

// fileMetadataObs creates the provenance observation required by internal/graph
// for a collected domain.File.
func fileMetadataObs(f domain.File, collectorID string, at time.Time) domain.Observation {
	val := fmt.Sprintf("mode=%04o uid=%d gid=%d", f.Mode&0o7777, f.UID, f.GID)
	return obsObserved(f.ID, "file.metadata", val, f.Path, collectorID, at)
}

// userHomeDirs returns bounded non-system user home directories under /Users.
func userHomeDirs(host darwinplat.HostReader) ([]string, error) {
	entries, partial, err := host.ReadDir("/Users", MaxUsers)
	if err != nil {
		return nil, err
	}
	var homes []string
	var inventoryErr error
	if partial {
		inventoryErr = errEnumerationLimit
	}
	for _, name := range entries {
		if name == "" || strings.HasPrefix(name, ".") || name == "Shared" || name == "Guest" {
			continue
		}
		p := path.Join("/Users", name)
		st, err := host.Stat(p)
		if err != nil {
			inventoryErr = err
			continue
		}
		if !st.IsDir || st.IsSymlink {
			continue
		}
		homes = append(homes, p)
	}
	sort.Strings(homes)
	return homes, inventoryErr
}

// isSupportedMacOSVersion checks whether a macOS marketing version (e.g. "15.3.1",
// "14.7", "26.0") is within Apple's actively security-maintained release window.
func isSupportedMacOSVersion(ver string) (bool, bool) {
	v := strings.TrimSpace(ver)
	if v == "" {
		return false, false
	}
	majorStr, _, _ := strings.Cut(v, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil || major <= 0 {
		return false, false
	}
	// macOS 13 (Ventura), 14 (Sonoma), 15 (Sequoia), 26+ (Tahoe) are actively maintained.
	return major >= 13, true
}

func cancelled(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil
}

// nativeInspector unwraps collector wrapper hosts (*gapHost, *readSet) and
// returns the optional darwinplat.NativeInspector interface when implemented.
func nativeInspector(host darwinplat.HostReader) (darwinplat.NativeInspector, bool) {
	for host != nil {
		if ni, ok := host.(darwinplat.NativeInspector); ok {
			return ni, true
		}
		switch h := host.(type) {
		case *gapHost:
			host = h.HostReader
		case *readSet:
			host = h.HostReader
		default:
			return nil, false
		}
	}
	return nil, false
}

// readPrefString reads an effective scalar macOS preference via NativeInspector
// (CoreFoundation CFPreferences on darwin/cgo, or MemoryHost.Prefs in tests).
func readPrefString(host darwinplat.HostReader, domain, key string) (string, bool) {
	ni, ok := nativeInspector(host)
	if !ok {
		return "", false
	}
	v, found, err := ni.ReadPreference(domain, key)
	if err != nil || !found {
		return "", false
	}
	return v, true
}

func readPrefBool(host darwinplat.HostReader, domain, key string) (bool, bool) {
	s, ok := readPrefString(host, domain, key)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "1":
		return true, true
	case "false", "no", "0":
		return false, true
	default:
		return false, false
	}
}

func readPrefInt(host darwinplat.HostReader, domain, key string) (int, bool) {
	s, ok := readPrefString(host, domain, key)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 32)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

// parseMacOSMajor extracts the major marketing version (e.g. 15 from "15.3.1"),
// returning 0 when empty or unparseable.
func parseMacOSMajor(ver string) int {
	v := strings.TrimSpace(ver)
	if v == "" {
		return 0
	}
	majorStr, _, _ := strings.Cut(v, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil || major <= 0 {
		return 0
	}
	return major
}

// recordCoverage updates coverage counters based on observation state and reason code.
func recordCoverage(cov *domain.Coverage, o domain.Observation) {
	cov.Attempted++
	switch o.State {
	case domain.Observed:
		cov.Successful++
	case domain.NotApplicable:
		cov.Unsupported++
	case domain.Unknown:
		if o.ReasonCode == domain.ReasonExcludedPolicy || o.ReasonCode == domain.ReasonUnsupportedKernel {
			cov.Unsupported++
		} else {
			cov.Inconclusive++
		}
	default:
		cov.Inconclusive++
	}
}
