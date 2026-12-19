package assessment

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const maxResourceOutcomesPerControl = 64

// evaluateResourceOutcomes performs genuine, evidence-backed per-resource
// evaluation for decomposed filesystem and package controls. Container controls
// (LASA-CTR-001/002/003) populate their ResourceOutcomes directly from their
// single shared authoritative evaluators in container_eval.go.
//
// SECURITY INVARIANTS:
//   - NEVER marks a resource PASS from zero-valued struct defaults without
//     positive, non-conflicting observed evidence (file.metadata, ACL state,
//     file.capability) and valid resource identity (ID, Path, Device, Inode).
//   - Requires positive evidence of complete "filesystem" collector coverage;
//     missing coverage records are treated as incomplete.
//   - Evaluates ALL applicable resources even when retained ResourceOutcomes
//     are capped at maxResourceOutcomesPerControl so truncation NEVER hides a
//     failing or unknown resource from the aggregate control status.
//   - Uses namespace + device + inode scoped ResourceIDs.
func evaluateResourceOutcomes(spec ControlSpec, res *domain.ControlResult, snap *domain.Snapshot) {
	if snap == nil || len(res.ResourceOutcomes) > 0 {
		return
	}
	if res.Status == domain.ControlNotApplicable || res.Status == domain.ControlNotAssessed {
		return
	}

	idx := buildSubjectObsIndex(snap)
	fsIncomplete := filesystemCollectorIncomplete(snap)
	totalFail, totalUnk := 0, 0

	record := func(cov *domain.ResourceCoverage, ro domain.ResourceOutcome) {
		switch ro.Status {
		case domain.ControlFail:
			totalFail++
		case domain.ControlUnknown, domain.ControlError:
			totalUnk++
		}
		if len(res.ResourceOutcomes) < maxResourceOutcomesPerControl {
			cov.Evaluated++
			res.ResourceOutcomes = append(res.ResourceOutcomes, ro)
		} else {
			cov.Omitted++
			cov.Truncated = true
			cov.TruncationReason = fmt.Sprintf("capped at %d resource outcomes", maxResourceOutcomesPerControl)
		}
	}

	switch spec.ID {
	case "LASA-FS-002":
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			if f.Kind != "service_config" {
				continue
			}
			cov.Applicable++
			rid := scopedFileResourceID(snap.Host.ID, f)
			mode := f.Mode & 0o7777
			metaObs, metaOK, metaConflict := idx.lookupObserved(f.ID, "file.metadata")
			var ev []string
			if metaOK && metaObs.ID != "" {
				ev = append(ev, metaObs.ID)
			}
			aclPermissive, aclUnsupported, aclReason := evaluateACLRestriction(f, 0o2)
			aclObsConflict := aclObservationConflicts(idx, f)
			metaValid, metaLegacy, metaReason := false, false, ""
			if metaOK && !metaConflict {
				metaValid, metaLegacy, metaReason = validateFileMetadataObservation(metaObs, f)
			}
			var ro domain.ResourceOutcome
			switch {
			case mode&0o022 != 0:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: "service configuration file is group- or world-writable", Namespace: f.MountNamespace, Evidence: ev,
				}
			case aclPermissive:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: fmt.Sprintf("mode=%04o acl=permissive_write", mode),
					Reason: aclReason, Namespace: f.MountNamespace, Evidence: ev,
				}
			case invalidFileIdentity(f):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("id=%q dev=%d ino=%d", f.ID, f.Device, f.Inode),
					Reason: "service configuration file lacks complete resource identity", Namespace: f.MountNamespace, Evidence: ev,
				}
			case mode == 0 || !metaOK || metaConflict:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing or conflicting", Namespace: f.MountNamespace, Evidence: ev,
				}
			case !metaValid:
				actual := "invalid file.metadata"
				if metaLegacy {
					actual = "legacy file.metadata (missing inode/device)"
					appendUniqueLimitation(res, "legacy_report_limitation: file.metadata observation omits required inode and device fields; rescan with current LASA to verify resource compliance")
				}
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: actual,
					Reason: metaReason, Namespace: f.MountNamespace, Evidence: ev,
				}
			case aclObsConflict || aclUnsupported:
				reason := aclReason
				if aclObsConflict {
					reason = "conflicting file.acl_present observation disagrees with file ACL metadata"
				}
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o acl=%s", mode, f.ACL),
					Reason: reason, Namespace: f.MountNamespace, Evidence: ev,
				}
			default:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlPass, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: "observed file.metadata and verified ACL state confirm safe service config permissions", Namespace: f.MountNamespace, Evidence: ev,
				}
			}
			record(cov, ro)
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-FS-004":
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			clean := filepath.Clean(f.Path)
			if clean != "/usr/bin" && clean != "/usr/sbin" && clean != "/usr/local/bin" && clean != "/usr/local/sbin" {
				continue
			}
			cov.Applicable++
			rid := scopedFileResourceID(snap.Host.ID, f)
			mode := f.Mode & 0o7777
			metaObs, metaOK, metaConflict := idx.lookupObserved(f.ID, "file.metadata")
			var ev []string
			if metaOK && metaObs.ID != "" {
				ev = append(ev, metaObs.ID)
			}
			aclPermissive, aclUnsupported, aclReason := evaluateACLRestriction(f, 0o2)
			aclObsConflict := aclObservationConflicts(idx, f)
			metaValid, metaLegacy, metaReason := false, false, ""
			if metaOK && !metaConflict {
				metaValid, metaLegacy, metaReason = validateFileMetadataObservation(metaObs, f)
			}
			var ro domain.ResourceOutcome
			switch {
			case f.UID != 0 || (mode&0o022 != 0):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlFail, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "search directory is non-root-owned or group/world writable", Namespace: f.MountNamespace, Evidence: ev,
				}
			case aclPermissive:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlFail, Actual: fmt.Sprintf("uid=%d mode=%04o acl=permissive_write", f.UID, mode),
					Reason: aclReason, Namespace: f.MountNamespace, Evidence: ev,
				}
			case invalidFileIdentity(f):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("id=%q dev=%d ino=%d", f.ID, f.Device, f.Inode),
					Reason: "file record lacks complete resource identity (id, path, device, inode); cannot verify", Namespace: f.MountNamespace, Evidence: ev,
				}
			case metaConflict:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: "conflicting file.metadata",
					Reason: "conflicting file.metadata observations for directory", Namespace: f.MountNamespace, Evidence: ev,
				}
			case mode == 0 || !metaOK:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing; cannot verify safe permissions", Namespace: f.MountNamespace, Evidence: ev,
				}
			case !metaValid:
				actual := "invalid file.metadata"
				if metaLegacy {
					actual = "legacy file.metadata (missing inode/device)"
					appendUniqueLimitation(res, "legacy_report_limitation: file.metadata observation omits required inode and device fields; rescan with current LASA to verify resource compliance")
				}
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: actual,
					Reason: metaReason, Namespace: f.MountNamespace, Evidence: ev,
				}
			case aclObsConflict || aclUnsupported:
				reason := aclReason
				if aclObsConflict {
					reason = "conflicting file.acl_present observation disagrees with file ACL metadata"
				}
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("uid=%d mode=%04o acl=%s", f.UID, mode, f.ACL),
					Reason: reason, Namespace: f.MountNamespace, Evidence: ev,
				}
			default:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlPass, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "observed file.metadata and verified ACL state confirm safe root-owned search directory", Namespace: f.MountNamespace, Evidence: ev,
				}
			}
			record(cov, ro)
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-FS-005":
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			capObs, capOK, capConflict := idx.lookupObserved(f.ID, "file.capability")
			hasAnyCapObs := len(idx[f.ID]["file.capability"]) > 0
			if f.Capabilities == "" && !hasAnyCapObs {
				continue
			}
			cov.Applicable++
			rid := scopedFileResourceID(snap.Host.ID, f)
			var ev []string
			if capOK && capObs.ID != "" {
				ev = append(ev, capObs.ID)
			}
			low := strings.ToLower(f.Capabilities)
			risky := strings.Contains(low, "cap_sys_admin") || strings.Contains(low, "cap_setuid") || strings.Contains(low, "cap_dac_override") || strings.Contains(low, "cap_sys_ptrace")
			var ro domain.ResourceOutcome
			switch {
			case risky:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: f.Capabilities,
					Reason: "file grants high-risk privilege-escalation Linux capability", Namespace: f.MountNamespace, Evidence: ev,
				}
			case invalidFileIdentity(f):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("id=%q dev=%d ino=%d", f.ID, f.Device, f.Inode),
					Reason: "file record lacks complete resource identity (id, path, device, inode); cannot verify", Namespace: f.MountNamespace, Evidence: ev,
				}
			case capConflict || !capOK:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: string(capObs.State),
					Reason: "file.capability observation is missing, unobserved, or conflicting", Namespace: f.MountNamespace, Evidence: ev,
				}
			default:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlPass, Actual: f.Capabilities,
					Reason: "observed file.capability confirms no high-risk escalation capability", Namespace: f.MountNamespace, Evidence: ev,
				}
			}
			record(cov, ro)
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-FS-006":
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			if f.Kind != "runtime_socket" && !strings.HasSuffix(f.Path, "docker.sock") && !strings.HasSuffix(f.Path, "containerd.sock") && !strings.HasSuffix(f.Path, "crio.sock") {
				continue
			}
			cov.Applicable++
			rid := scopedFileResourceID(snap.Host.ID, f)
			mode := f.Mode & 0o7777
			metaObs, metaOK, metaConflict := idx.lookupObserved(f.ID, "file.metadata")
			var ev []string
			if metaOK && metaObs.ID != "" {
				ev = append(ev, metaObs.ID)
			}
			aclPermissive, aclUnsupported, aclReason := evaluateACLRestriction(f, 0o6)
			aclObsConflict := aclObservationConflicts(idx, f)
			metaValid, metaLegacy, metaReason := false, false, ""
			if metaOK && !metaConflict {
				metaValid, metaLegacy, metaReason = validateFileMetadataObservation(metaObs, f)
			}
			var ro domain.ResourceOutcome
			switch {
			case mode&0o006 != 0:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: fmt.Sprintf("runtime socket mode %04o grants world read/write access", mode), Namespace: f.MountNamespace, Evidence: ev,
				}
			case aclPermissive:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: fmt.Sprintf("mode=%04o acl=permissive_rw", mode),
					Reason: aclReason, Namespace: f.MountNamespace, Evidence: ev,
				}
			case invalidFileIdentity(f):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("id=%q dev=%d ino=%d", f.ID, f.Device, f.Inode),
					Reason: "runtime socket record lacks complete resource identity (id, path, device, inode); cannot verify", Namespace: f.MountNamespace, Evidence: ev,
				}
			case mode == 0 || !metaOK || metaConflict:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing or conflicting", Namespace: f.MountNamespace, Evidence: ev,
				}
			case !metaValid:
				actual := "invalid file.metadata"
				if metaLegacy {
					actual = "legacy file.metadata (missing inode/device)"
					appendUniqueLimitation(res, "legacy_report_limitation: file.metadata observation omits required inode and device fields; rescan with current LASA to verify resource compliance")
				}
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: actual,
					Reason: metaReason, Namespace: f.MountNamespace, Evidence: ev,
				}
			case aclObsConflict || aclUnsupported:
				reason := aclReason
				if aclObsConflict {
					reason = "conflicting file.acl_present observation disagrees with file ACL metadata"
				}
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o acl=%s", mode, f.ACL),
					Reason: reason, Namespace: f.MountNamespace, Evidence: ev,
				}
			default:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlPass, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: "observed file.metadata and verified ACL state confirm safe runtime socket permissions", Namespace: f.MountNamespace, Evidence: ev,
				}
			}
			record(cov, ro)
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-PKG-004":
		st := snap.VulnDB
		if st != nil && st.Available && !st.FutureTimestamp && !st.Stale && st.DistroCovered && len(snap.Vulnerabilities) > 0 {
			cov := &domain.ResourceCoverage{Discovered: len(snap.Vulnerabilities)}
			for _, v := range snap.Vulnerabilities {
				if v.Severity != "critical" && v.Severity != "high" {
					continue
				}
				cov.Applicable++
				record(cov, domain.ResourceOutcome{
					ResourceID:   domain.Hash(snap.Host.ID, "package", v.Ecosystem, v.Package, v.InstalledVersion, v.ID),
					ResourceType: "package",
					ResourceName: v.Package + "@" + v.InstalledVersion,
					Status:       domain.ControlFail,
					Actual:       fmt.Sprintf("%s (%s, runtime=%s)", v.ID, v.Severity, v.RuntimeState),
					Reason:       v.Summary,
				})
			}
			if cov.Applicable > 0 {
				res.ResourceCoverage = cov
			}
		}
	}

	// Propagate FULL-population (not just retained 64!) resource outcomes into
	// aggregate control status so truncation can NEVER mask a failure or gap.
	if totalFail > 0 && res.Status != domain.ControlFail {
		res.Status = domain.ControlFail
		res.Reason = fmt.Sprintf("%d applicable resource(s) failed control evaluation", totalFail)
	} else if totalFail == 0 && totalUnk > 0 && res.Status == domain.ControlPass {
		res.Status = domain.ControlUnknown
		res.ReasonCode = domain.ReasonIncomplete
		res.Reason = fmt.Sprintf("%d applicable resource(s) lack complete evidence; aggregate cannot pass", totalUnk)
	} else if fsIncomplete && (spec.ID == "LASA-FS-002" || spec.ID == "LASA-FS-004" || spec.ID == "LASA-FS-005" || spec.ID == "LASA-FS-006" || spec.ID == "LASA-CTR-004") && res.Status == domain.ControlPass {
		res.Status = domain.ControlUnknown
		res.ReasonCode = domain.ReasonIncomplete
		res.Reason = "filesystem collector coverage is missing or incomplete; aggregate cannot pass"
	}
}

// filesystemCollectorIncomplete requires positive evidence that the filesystem
// collector ran and completed cleanly. Missing coverage records NEVER imply
// complete enumeration.
func filesystemCollectorIncomplete(snap *domain.Snapshot) bool {
	if snap == nil {
		return true
	}
	found := false
	for _, c := range snap.Coverage {
		if c.Collector == "filesystem" {
			found = true
			if !c.Complete {
				return true
			}
		}
	}
	return !found
}

func invalidFileIdentity(f domain.File) bool {
	return strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Path) == "" || f.Inode == 0 || f.Device == 0
}

// fileMetadataConsistent returns true ONLY when obs.Value is non-empty,
// well-formed, free of duplicate or unexpected keys, contains all five
// essential metadata fields (mode, uid, gid, inode, device), and matches f.
// Only called from container_eval_test.go, which //go:build linux excludes
// on other platforms (this logic is exercised there, not production-dead).
//
//lint:ignore U1000 only called from the Linux-only container_eval_test.go
func fileMetadataConsistent(obs domain.Observation, f domain.File) bool {
	valid, _, _ := validateFileMetadataObservation(obs, f)
	return valid
}

// ValidateFileMetadataObservation strictly parses and validates a file.metadata
// observation against f. Empty, malformed, duplicate, unexpected-key,
// conflicting, or incomplete observations never validate as compliant.
// Legacy reports containing only mode/uid/gid (without inode/device) are
// explicitly classified with legacy=true so they surface a clear
// legacy_report_limitation rather than passing or failing ambiguously.
func ValidateFileMetadataObservation(obs domain.Observation, f domain.File) (valid bool, legacy bool, reason string) {
	return validateFileMetadataObservation(obs, f)
}

// validateFileMetadataObservation is the unexported implementation used by
// resource outcome evaluation and exported via ValidateFileMetadataObservation.
func validateFileMetadataObservation(obs domain.Observation, f domain.File) (valid bool, legacy bool, reason string) {
	trimmed := strings.TrimSpace(obs.Value)
	if trimmed == "" {
		return false, false, "file.metadata observation value is empty; cannot establish verified compliance"
	}
	seen := make(map[string]bool, 5)
	for _, tok := range strings.Fields(trimmed) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || k == "" || v == "" {
			return false, false, fmt.Sprintf("malformed token %q in file.metadata observation", tok)
		}
		if seen[k] {
			return false, false, fmt.Sprintf("duplicate %q field in file.metadata observation", k)
		}
		seen[k] = true
		switch k {
		case "mode":
			parsed, err := strconv.ParseUint(v, 0, 32)
			if err != nil {
				return false, false, fmt.Sprintf("invalid mode value %q in file.metadata observation", v)
			}
			if uint32(parsed)&0o7777 != f.Mode&0o7777 {
				return false, false, fmt.Sprintf("file.metadata mode %04o disagrees with file record mode %04o", uint32(parsed)&0o7777, f.Mode&0o7777)
			}
		case "uid":
			parsed, err := strconv.ParseUint(v, 10, 32)
			if err != nil || uint32(parsed) != f.UID {
				return false, false, fmt.Sprintf("file.metadata uid %q disagrees with file record uid %d", v, f.UID)
			}
		case "gid":
			parsed, err := strconv.ParseUint(v, 10, 32)
			if err != nil || uint32(parsed) != f.GID {
				return false, false, fmt.Sprintf("file.metadata gid %q disagrees with file record gid %d", v, f.GID)
			}
		case "inode":
			parsed, err := strconv.ParseUint(v, 10, 64)
			if err != nil || parsed == 0 || parsed != f.Inode {
				return false, false, fmt.Sprintf("file.metadata inode %q disagrees with file record inode %d", v, f.Inode)
			}
		case "device":
			parsed, err := strconv.ParseUint(v, 10, 64)
			if err != nil || parsed == 0 || parsed != f.Device {
				return false, false, fmt.Sprintf("file.metadata device %q disagrees with file record device %d", v, f.Device)
			}
		default:
			return false, false, fmt.Sprintf("unexpected field %q in file.metadata observation", k)
		}
	}
	if seen["mode"] && seen["uid"] && seen["gid"] && seen["inode"] && seen["device"] {
		return true, false, ""
	}
	if seen["mode"] && seen["uid"] && seen["gid"] && !seen["inode"] && !seen["device"] {
		return false, true, "legacy_report_limitation: file.metadata observation omits required inode and device identity fields; rescan with current LASA for verified compliance"
	}
	return false, false, "incomplete file.metadata observation: requires all essential fields (mode, uid, gid, inode, device)"
}

func appendUniqueLimitation(res *domain.ControlResult, msg string) {
	if res == nil || msg == "" {
		return
	}
	for _, existing := range res.Limitations {
		if existing == msg {
			return
		}
	}
	res.Limitations = append(res.Limitations, msg)
}

func aclObservationConflicts(idx subjectObsIndex, f domain.File) bool {
	obs, ok, conflict := idx.lookupObserved(f.ID, "file.acl_present")
	if conflict {
		return true
	}
	if !ok {
		// If an explicit non-observed (unknown) file.acl_present observation exists, treat as inaccessible.
		if list := idx[f.ID]["file.acl_present"]; len(list) > 0 {
			for _, o := range list {
				if o.State == domain.Unknown {
					return true
				}
			}
		}
		return false
	}
	switch strings.ToLower(strings.TrimSpace(obs.Value)) {
	case "true":
		return f.ACL != domain.Observed
	case "false":
		return f.ACL != domain.NotObserved
	default:
		return true
	}
}

// evaluateACLRestriction validates POSIX ACL state strictly:
//   - Only domain.NotObserved, or domain.Observed with complete, valid,
//     non-permissive POSIX.1e entries, may pass.
//   - Permissive non-root user/group (masked by ACL_MASK) or other bits -> permissive=true (FAIL).
//   - Missing/unknown/inaccessible ACL state, empty observed ACL, unsupported
//     ACL tag, or extended user/group entries without ACL_MASK -> unsupported=true (UNKNOWN).
func evaluateACLRestriction(f domain.File, needMask uint8) (permissive bool, unsupported bool, reason string) {
	switch f.ACL {
	case domain.NotObserved:
		return false, false, ""
	case domain.Observed:
		if len(f.ACLEntries) == 0 {
			return false, true, "observed POSIX ACL has no parsed entries; cannot confirm write restriction"
		}
		hasMask := false
		hasExtended := false
		var maskPerms uint8 = 0o7
		for _, e := range f.ACLEntries {
			if e.Default {
				continue
			}
			switch e.Tag {
			case "user_obj", "group_obj", "other":
			case "user", "group":
				hasExtended = true
			case "mask":
				hasMask = true
				maskPerms = e.Perms & 0o7
			default:
				return false, true, fmt.Sprintf("unsupported POSIX ACL entry tag %q; cannot verify restriction", e.Tag)
			}
		}
		if hasExtended && !hasMask {
			return false, true, "extended POSIX ACL is missing required mask entry; cannot verify effective permissions"
		}
		for _, e := range f.ACLEntries {
			if e.Default {
				continue
			}
			eff := e.Perms & 0o7
			switch e.Tag {
			case "user":
				if e.ID != 0 {
					if hasMask {
						eff &= maskPerms
					}
					if eff&needMask != 0 {
						return true, false, "POSIX ACL grants restricted permission to non-root user"
					}
				}
			case "group":
				if e.ID != 0 {
					if hasMask {
						eff &= maskPerms
					}
					if eff&needMask != 0 {
						return true, false, "POSIX ACL grants restricted permission to non-root group"
					}
				}
			case "other":
				if eff&needMask != 0 {
					return true, false, "POSIX ACL grants restricted permission to other"
				}
			}
		}
		return false, false, ""
	default:
		return false, true, fmt.Sprintf("POSIX ACL state is %q (missing, inaccessible, or unknown); cannot confirm absence of ACL grant", f.ACL)
	}
}

func scopedFileResourceID(hostID string, f domain.File) string {
	return domain.Hash(hostID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), filepath.Clean(f.Path))
}
