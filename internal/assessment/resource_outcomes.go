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
			case metaConflict || (metaOK && !fileMetadataConsistent(metaObs, f)):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: "conflicting file.metadata",
					Reason: "conflicting or inconsistent file.metadata observation for directory", Namespace: f.MountNamespace, Evidence: ev,
				}
			case mode == 0 || !metaOK:
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing; cannot verify safe permissions", Namespace: f.MountNamespace, Evidence: ev,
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
			case mode == 0 || !metaOK || metaConflict || !fileMetadataConsistent(metaObs, f):
				ro = domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing, conflicting, or inconsistent", Namespace: f.MountNamespace, Evidence: ev,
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
		if len(snap.Vulnerabilities) > 0 {
			cov := &domain.ResourceCoverage{Discovered: len(snap.Vulnerabilities), Applicable: len(snap.Vulnerabilities)}
			for _, v := range snap.Vulnerabilities {
				record(cov, domain.ResourceOutcome{
					ResourceID:   domain.Hash(snap.Host.ID, "package", v.Ecosystem, v.Package, v.InstalledVersion, v.ID),
					ResourceType: "package",
					ResourceName: v.Package + "@" + v.InstalledVersion,
					Status:       domain.ControlFail,
					Actual:       fmt.Sprintf("%s (%s, runtime=%s)", v.ID, v.Severity, v.RuntimeState),
					Reason:       v.Summary,
				})
			}
			res.ResourceCoverage = cov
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
	} else if fsIncomplete && (spec.ID == "LASA-FS-004" || spec.ID == "LASA-FS-005" || spec.ID == "LASA-FS-006") && res.Status == domain.ControlPass {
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

// fileMetadataConsistent checks that any key=value tokens present in an
// observed file.metadata fact agree with the normalized domain.File fields.
func fileMetadataConsistent(obs domain.Observation, f domain.File) bool {
	if strings.TrimSpace(obs.Value) == "" {
		return true
	}
	for _, tok := range strings.Fields(obs.Value) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "mode":
			parsed, err := strconv.ParseUint(v, 0, 32)
			if err != nil {
				return false
			}
			if uint32(parsed)&0o7777 != f.Mode&0o7777 {
				return false
			}
		case "uid":
			parsed, err := strconv.ParseUint(v, 10, 32)
			if err != nil || uint32(parsed) != f.UID {
				return false
			}
		case "gid":
			parsed, err := strconv.ParseUint(v, 10, 32)
			if err != nil || uint32(parsed) != f.GID {
				return false
			}
		case "inode":
			parsed, err := strconv.ParseUint(v, 10, 64)
			if err != nil || parsed != f.Inode {
				return false
			}
		case "device":
			parsed, err := strconv.ParseUint(v, 10, 64)
			if err != nil || parsed != f.Device {
				return false
			}
		}
	}
	return true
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
