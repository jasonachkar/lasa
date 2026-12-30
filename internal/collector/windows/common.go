// Package windows implements strictly read-only, offline-first, zero-subprocess
// native Windows security collectors backed by internal/platform/windows.SystemProvider
// and internal/authz/winacl.
//
// Security invariants enforced across all collectors:
//   - Zero PowerShell, CMD, wmic, sc.exe, netsh, or external subprocess execution.
//   - Never queries WMI Win32_Product or reads SAM, SECURITY, or LSA\Secrets hives.
//   - Never fabricates PASS when evidence is missing, unreadable, or access-denied;
//     emits honest domain.Unknown (or domain.NotApplicable when genuinely absent).
//   - Bounded reads/enumerations and context cancellation checks throughout.
package windows

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/authz/winacl"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

var errIncompleteSignature = errors.New("incomplete Authenticode verification")

func classifySignatureEvidence(st winplat.SignatureStatus) (failed bool, incomplete bool) {
	if st.OfflineTrustEstablished() {
		return false, false
	}
	if st.IncompleteVerification {
		return false, true
	}
	if !st.Signed {
		return true, false
	}
	if st.CryptographicValid && !st.SignerTrusted {
		return true, false
	}
	return false, true
}

const (
	// MaxConfigFileBytes bounds single configuration file reads (e.g. sshd_config, hosts, audit.csv).
	MaxConfigFileBytes int64 = 1 << 20 // 1 MiB
	// MaxTasksInspect caps scheduled task XML files inspected in System32\Tasks.
	MaxTasksInspect = 256
	// MaxRunEntries caps autorun values enumerated per registry key.
	MaxRunEntries = 512
	// MaxFirewallRules caps Windows Firewall rules inspected.
	MaxFirewallRules = 4096
	// MaxIFEOKeys caps IFEO subkeys inspected.
	MaxIFEOKeys = 1024
	// MaxCOMKeys caps HKCU CLSID subkeys inspected.
	MaxCOMKeys = 1024
	// MaxMachineKeys caps private key files inspected in MachineKeys.
	MaxMachineKeys = 256
	// MaxServicesInspect caps SCM services analyzed for binary/DACL posture.
	MaxServicesInspect = 2048
	// MaxPathDirs caps system PATH entries evaluated for writability.
	MaxPathDirs = 128
)

// obsObserved emits an observed canonical Windows observation.
func obsObserved(subject, key, value, source, collectorID string, at time.Time) domain.Observation {
	o := domain.Fact(subject, key, value, source, collectorID, domain.Observed, at)
	o.OSScope = "windows"
	o.Confidence = "high"
	o.Assurance = domain.AssuranceRuntimeObserved
	return o
}

// obsBool emits an observed boolean canonical Windows observation.
func obsBool(subject, key string, val bool, source, collectorID string, at time.Time) domain.Observation {
	return obsObserved(subject, key, strconv.FormatBool(val), source, collectorID, at)
}

// obsInt emits an observed integer canonical Windows observation.
func obsInt(subject, key string, val int, source, collectorID string, at time.Time) domain.Observation {
	return obsObserved(subject, key, strconv.Itoa(val), source, collectorID, at)
}

// obsUnknown emits an honest Unknown observation when evidence is missing,
// unreadable, blocked, or access-denied. Never fabricates passing evidence.
func obsUnknown(subject, key, source, collectorID, reason string, err error, at time.Time) domain.Observation {
	o := domain.Fact(subject, key, "", source, collectorID, domain.Unknown, at)
	o.OSScope = "windows"
	o.Confidence = "low"
	o.Assurance = domain.AssuranceNone
	if reason != "" {
		o.Limitations = []string{reason}
	}
	if err != nil {
		switch {
		case errors.Is(err, winplat.ErrBlockedRegistryPath):
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		case isAccessDenied(err):
			o.ErrorCode = "PERMISSION_DENIED"
			o.ReasonCode = domain.ReasonPermissionDenied
		case errors.Is(err, winplat.ErrNotFound) || errors.Is(err, os.ErrNotExist):
			o.ErrorCode = "NOT_FOUND"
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

// obsNA emits an explicit NotApplicable observation when a Windows role or
// feature prerequisite is observed as absent on this host.
func obsNA(subject, key, value, source, collectorID string, at time.Time) domain.Observation {
	o := domain.Fact(subject, key, value, source, collectorID, domain.NotApplicable, at)
	o.OSScope = "windows"
	o.Confidence = "high"
	o.ReasonCode = domain.ReasonNotApplicable
	return o
}

// recordObs appends an observation to the batch and updates coverage counters.
func recordObs(b *domain.Batch, o domain.Observation) {
	b.Observations = append(b.Observations, o)
	b.Coverage.Attempted++
	switch o.State {
	case domain.Observed:
		b.Coverage.Successful++
	case domain.NotApplicable:
		b.Coverage.Unsupported++
	default:
		b.Coverage.Inconclusive++
	}
}

func cancelled(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil
}

// parentKeyReadable reports whether a known HKLM parent registry key exists and
// exposes at least one readable value, distinguishing an unconfigured optional
// policy value on a real Windows host from an empty fixture or access-denied hive.
func parentKeyReadable(p winplat.SystemProvider, hive, subkey string) bool {
	if p == nil {
		return false
	}
	vals, err := p.EnumValues(hive, subkey)
	return err == nil && len(vals) > 0
}

// isNotExistError reports whether err indicates a genuinely absent registry
// value or key (and specifically NOT access denied / privilege denial).
func isNotExistError(err error) bool {
	return err != nil && !isAccessDenied(err) && (errors.Is(err, os.ErrNotExist) || strings.Contains(strings.ToLower(err.Error()), "not found") || strings.Contains(strings.ToLower(err.Error()), "not exist"))
}

func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "access is denied") ||
		strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "read_control denied")
}

func regSource(root, subkey, name string) string {
	s := winplat.NormalizeRegRoot(root) + `\` + strings.Trim(subkey, `\`)
	if name != "" {
		s += `\` + name
	}
	return s
}

// readRegDWORD reads a DWORD (or numeric string) from the first readable registry location.
func readRegDWORD(p winplat.SystemProvider, candidates [][3]string) (uint32, string, error) {
	var lastErr error
	var lastSrc string
	for _, c := range candidates {
		src := regSource(c[0], c[1], c[2])
		if lastSrc == "" {
			lastSrc = src
		}
		v, err := p.ReadValue(c[0], c[1], c[2])
		if err != nil {
			if lastErr == nil || isAccessDenied(err) {
				lastErr = err
				lastSrc = src
			}
			continue
		}
		switch v.Type {
		case winplat.RegDWORD:
			return v.DWORD, src, nil
		case winplat.RegQWORD:
			if v.QWORD > math.MaxUint32 {
				lastErr = fmt.Errorf("registry qword value %d overflows uint32", v.QWORD)
				lastSrc = src
				continue
			}
			return uint32(v.QWORD), src, nil
		case winplat.RegSZ, winplat.RegExpandSZ:
			n, perr := strconv.ParseUint(strings.TrimSpace(v.StringVal), 10, 32)
			if perr != nil {
				if lastErr == nil || !isAccessDenied(lastErr) {
					lastErr = fmt.Errorf("registry string value %q is not a uint32: %w", v.StringVal, perr)
					lastSrc = src
				}
				continue
			}
			return uint32(n), src, nil
		default:
			if lastErr == nil || !isAccessDenied(lastErr) {
				lastErr = fmt.Errorf("registry value has unsupported numeric type %d", v.Type)
				lastSrc = src
			}
			continue
		}
	}
	if lastErr == nil {
		lastErr = winplat.ErrNotFound
	}
	return 0, lastSrc, lastErr
}

// readRegString reads a string registry value from the first readable location.
func readRegString(p winplat.SystemProvider, candidates [][3]string) (string, string, error) {
	var lastErr error
	var lastSrc string
	for _, c := range candidates {
		src := regSource(c[0], c[1], c[2])
		if lastSrc == "" {
			lastSrc = src
		}
		v, err := p.ReadValue(c[0], c[1], c[2])
		if err != nil {
			if lastErr == nil || isAccessDenied(err) {
				lastErr = err
				lastSrc = src
			}
			continue
		}
		if v.Type == winplat.RegDWORD {
			return strconv.FormatUint(uint64(v.DWORD), 10), src, nil
		}
		return strings.TrimSpace(v.StringVal), src, nil
	}
	if lastErr == nil {
		lastErr = winplat.ErrNotFound
	}
	return "", lastSrc, lastErr
}

// readRegMultiString reads a REG_MULTI_SZ (or comma/space-delimited REG_SZ) value.
func readRegMultiString(p winplat.SystemProvider, root, subkey, name string) ([]string, string, error) {
	src := regSource(root, subkey, name)
	v, err := p.ReadValue(root, subkey, name)
	if err != nil {
		return nil, src, err
	}
	if len(v.MultiString) > 0 {
		var out []string
		for _, item := range v.MultiString {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out, src, nil
	}
	if strings.TrimSpace(v.StringVal) != "" {
		fields := strings.FieldsFunc(v.StringVal, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r'
		})
		var out []string
		for _, f := range fields {
			if s := strings.TrimSpace(f); s != "" {
				out = append(out, s)
			}
		}
		return out, src, nil
	}
	return nil, src, nil
}

// winParentDirs returns ancestor directories of a cleaned Windows path from
// immediate parent up to drive root (e.g. C:\Program Files\App, C:\Program Files, C:\).
func winParentDirs(winPath string) []string {
	clean := winplat.CleanWinPath(winPath)
	if clean == "" {
		return nil
	}
	var out []string
	cur := clean
	for {
		idx := strings.LastIndex(cur, `\`)
		if idx < 0 {
			break
		}
		parent := cur[:idx]
		if len(parent) == 2 && parent[1] == ':' {
			parent += `\`
			out = append(out, parent)
			break
		}
		if parent == "" || parent == cur {
			break
		}
		out = append(out, parent)
		cur = parent
	}
	return out
}

// evalPathNonAdminModify evaluates whether a standard non-administrative user
// can modify a file/directory directly or replace it via a writable ancestor directory.
// Returns (directWritable, ancestorWritable, ok). Called by
// WritableResourceCollector (writable_resources.go) per real service binary,
// PATH directory, system directory, and scheduled-task file/action.
func evalPathNonAdminModify(p winplat.SystemProvider, targetPath string, isDir bool) (bool, bool, bool) {
	clean := winplat.CleanWinPath(targetPath)
	if clean == "" {
		return false, false, false
	}
	rawSD, err := p.GetFileSD(clean)
	if err != nil || len(rawSD) == 0 {
		return false, false, false
	}
	targetSD, err := winacl.ParseBinarySD(rawSD)
	if err != nil {
		return false, false, false
	}

	objType := winacl.ObjectFile
	if isDir {
		objType = winacl.ObjectDirectory
	}
	directDec := winacl.NonAdminCanModify(targetSD, objType)
	directWritable := directDec.Outcome == winacl.Allow

	var ancSDs []winacl.SecurityDescriptor
	for _, parent := range winParentDirs(clean) {
		if psd, perr := p.GetFileSD(parent); perr == nil && len(psd) > 0 {
			if parsed, serr := winacl.ParseBinarySD(psd); serr == nil {
				ancSDs = append(ancSDs, parsed)
			}
		}
	}
	pathDec := winacl.NonAdminCanModifyPath(ancSDs, targetSD, isDir)
	ancestorWritable := !directWritable && pathDec.Outcome == winacl.Allow
	return directWritable, ancestorWritable, true
}

// evalKeyNonAdminModify evaluates whether a standard non-admin user can modify
// a registry key. Called by WritableResourceCollector.collectRegistryKeys
// (writable_resources.go) for the Services/Lsa and autorun registry keys.
func evalKeyNonAdminModify(p winplat.SystemProvider, root, subkey string) (bool, bool, error) {
	rawSD, err := p.GetKeySD(root, subkey)
	if err != nil {
		return false, false, err
	}
	sd, err := winacl.ParseBinarySD(rawSD)
	if err != nil {
		return false, false, err
	}
	dec := winacl.NonAdminCanModify(sd, winacl.ObjectRegistryKey)
	if dec.Outcome == winacl.Unknown {
		return false, false, nil
	}
	return dec.Outcome == winacl.Allow, true, nil
}

// parseWindowsFiletime converts an 8-byte little-endian Windows FILETIME
// (100-nanosecond intervals since 1601-01-01 UTC) into time.Time.
func parseWindowsFiletime(raw []byte) (time.Time, bool) {
	if len(raw) < 8 {
		return time.Time{}, false
	}
	ft := binary.LittleEndian.Uint64(raw[:8])
	return filetimeUint64ToTime(ft)
}

func filetimeUint64ToTime(ft uint64) (time.Time, bool) {
	// Difference between 1601-01-01 and 1970-01-01 in 100ns ticks.
	const epochDiff uint64 = 116444736000000000
	if ft <= epochDiff {
		return time.Time{}, false
	}
	ticks := ft - epochDiff
	if ticks > uint64(math.MaxInt64)/100 {
		return time.Time{}, false
	}
	nsec := int64(ticks) * 100
	t := time.Unix(0, nsec).UTC()
	if t.Year() < 2000 || t.Year() > 2100 {
		return time.Time{}, false
	}
	return t, true
}

// parseFlexibleDate parses common Windows timestamp strings (ISO-8601, RFC3339,
// US MM/DD/YYYY, YYYYMMDD, WindowsUpdate LastSuccessTime).
func parseFlexibleDate(s string) (time.Time, bool) {
	v := strings.TrimSpace(s)
	if v == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02",
		"01/02/2006",
		"1/2/2006",
		"20060102",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// isSupportedWindowsBuild reports whether a Windows NT build number is within
// Microsoft's supported servicing window.
func isSupportedWindowsBuild(build uint32, isServer bool) bool {
	if build >= 22621 { // Windows 11 22H2/23H2/24H2+, Windows Server 2025 (26100+)
		return true
	}
	if isServer {
		// Windows Server 2019 (17763) and Server 2022 (20348)
		return build == 17763 || build >= 20348
	}
	// Windows 10 22H2 (19045)
	return build >= 19045
}

// isLocalSystemAccount reports whether account identifies NT AUTHORITY\SYSTEM.
// Called by writable_resources.go's taskRunsPrivileged.
func isLocalSystemAccount(account string) bool {
	a := strings.ToLower(strings.TrimSpace(account))
	return a == "localsystem" ||
		a == `nt authority\system` ||
		a == `.\localsystem` ||
		a == "system" ||
		strings.EqualFold(a, winacl.LocalSystemSID)
}

func isStandardWindowsBinaryDir(binPath string) bool {
	if binPath == "" {
		return false
	}
	if winplat.IsSystemRoot(binPath) {
		return true
	}
	upper := strings.ToUpper(winplat.CleanWinPath(binPath))
	for _, prefix := range []string{`C:\PROGRAM FILES\`, `C:\PROGRAM FILES (X86)\`} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

func isLoopbackAddr(addr string) bool {
	a := strings.Trim(strings.TrimSpace(addr), "[]")
	ip := net.ParseIP(a)
	return ip != nil && ip.IsLoopback()
}

// asciiLower lowercases only ASCII A-Z, leaving every other byte (including
// invalid UTF-8) untouched, so the result always has exactly the same byte
// length as s -- unlike strings.ToLower. See
// internal/platform/windows.asciiLowerSameLength's comment for the real
// crash this exact pattern caused the first time it was fuzzed.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// expandWindowsEnv expands %SystemRoot%/%windir%/%ProgramFiles% tokens.
// Called by writable_resources.go when resolving the machine PATH.
func expandWindowsEnv(p, systemRoot string) string {
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	s := strings.TrimSpace(p)
	// winplat.asciiLowerSameLength-equivalent, not strings.ToLower: idx below
	// indexes directly into s, and strings.ToLower is not guaranteed to
	// preserve byte length (invalid UTF-8 or certain Unicode case changes
	// can grow it) -- the exact bug class that crashed
	// ExtractServiceBinaryPath/IsUnquotedServicePath the first time this
	// session's fuzzing reached internal/platform/windows. s here comes
	// from a registry-sourced PATH value, not a hardcoded constant.
	lower := asciiLower(s)
	for _, token := range []string{"%systemroot%", "%windir%"} {
		if idx := strings.Index(lower, token); idx >= 0 {
			s = s[:idx] + systemRoot + s[idx+len(token):]
			lower = asciiLower(s)
		}
	}
	if strings.HasPrefix(lower, "%programfiles%") {
		s = `C:\Program Files` + s[len("%programfiles%"):]
	}
	if strings.HasPrefix(lower, "%programdata%") {
		s = `C:\ProgramData` + s[len("%programdata%"):]
	}
	return winplat.CleanWinPath(s)
}

// Not yet called -- a prepared helper for Windows collector work not yet written (see the per-resource writability gap noted on evalPathNonAdminModify above).
//
//lint:ignore U1000 prepared helper, not yet called
func toDomainWinFile(hostID, kind string, entry winplat.FileEntry, ownerSID string) domain.File {
	clean := winplat.CleanWinPath(entry.Path)
	aclState := domain.Unknown
	if len(entry.RawSD) > 0 {
		aclState = domain.Observed
	}
	f := domain.File{
		ID:       domain.Hash(hostID, "win-file", strings.ToLower(clean)),
		Path:     clean,
		Kind:     kind,
		ACL:      aclState,
		ReadOnly: domain.NotObserved,
	}
	if ownerSID != "" {
		f.OwnerPrincipal = &domain.Principal{
			Scheme: "windows_sid",
			ID:     ownerSID,
		}
	}
	if entry.IsDir && f.Kind == "" {
		f.Kind = "directory"
	}
	return f
}

// Not yet called -- a prepared helper for Windows collector work not yet written (see the per-resource writability gap noted on evalPathNonAdminModify above).
//
//lint:ignore U1000 prepared helper, not yet called
func winDirBaseName(p string) string {
	clean := winplat.CleanWinPath(p)
	if idx := strings.LastIndex(clean, `\`); idx >= 0 && idx+1 < len(clean) {
		return clean[idx+1:]
	}
	return filepath.Base(clean)
}

// refusals remembers access-denied reads, so that finding nothing among the
// values that could be read is not reported as finding nothing.
type refusals struct{ err error }

func (r *refusals) note(err error) {
	if errors.Is(err, fs.ErrPermission) {
		r.err = err
	}
}

// count records n, or unknown when nothing was found and a read was refused.
func (r refusals) count(subject, key string, n int, source, collectorID string, at time.Time) domain.Observation {
	if n == 0 && r.err != nil {
		return r.unknown(subject, key, source, collectorID, at)
	}
	return obsInt(subject, key, n, source, collectorID, at)
}

func (r refusals) unknown(subject, key, source, collectorID string, at time.Time) domain.Observation {
	return obsUnknown(subject, key, source, collectorID, "access to some entries was denied", r.err, at)
}
