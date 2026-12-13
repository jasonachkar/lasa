package assessment

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const maxResourceOutcomesPerControl = 64

// evaluateResourceOutcomes performs genuine, evidence-backed per-resource
// evaluation for decomposed filesystem and package controls. Container controls
// (LASA-CTR-001/002/003) populate their ResourceOutcomes directly from their
// single shared authoritative evaluators in container_eval.go.
//
// SECURITY INVARIANT:
//   - NEVER marks a resource PASS from zero-valued struct defaults without
//     positive, non-conflicting observed evidence (file.metadata, ACL state,
//     file.capability).
//   - Uses namespace + device + inode scoped ResourceIDs.
func evaluateResourceOutcomes(spec ControlSpec, res *domain.ControlResult, snap *domain.Snapshot) {
	if snap == nil || len(res.ResourceOutcomes) > 0 {
		return
	}
	if res.Status == domain.ControlNotApplicable || res.Status == domain.ControlNotAssessed {
		return
	}

	idx := buildSubjectObsIndex(snap)

	switch spec.ID {
	case "LASA-FS-004":
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			clean := filepath.Clean(f.Path)
			if clean != "/usr/bin" && clean != "/usr/sbin" && clean != "/usr/local/bin" && clean != "/usr/local/sbin" {
				continue
			}
			cov.Applicable++
			if len(res.ResourceOutcomes) >= maxResourceOutcomesPerControl {
				cov.Omitted++
				cov.Truncated = true
				cov.TruncationReason = fmt.Sprintf("capped at %d resource outcomes", maxResourceOutcomesPerControl)
				continue
			}
			cov.Evaluated++
			rid := scopedFileResourceID(snap.Host.ID, f)
			mode := f.Mode & 0o7777
			metaObs, metaOK, metaConflict := idx.lookupObserved(f.ID, "file.metadata")
			var ev []string
			if metaOK && metaObs.ID != "" {
				ev = append(ev, metaObs.ID)
			}
			switch {
			case metaConflict:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: "conflicting file.metadata",
					Reason: "conflicting file.metadata observations for directory", Namespace: f.MountNamespace, Evidence: ev,
				})
			case f.UID != 0 || (mode&0o022 != 0):
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlFail, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "search directory is non-root-owned or group/world writable", Namespace: f.MountNamespace, Evidence: ev,
				})
			case mode == 0 || !metaOK:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing; cannot verify safe permissions", Namespace: f.MountNamespace, Evidence: ev,
				})
			case f.ACL == domain.Unknown || (f.ACL == domain.Observed && len(f.ACLEntries) == 0):
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("uid=%d mode=%04o acl=%s", f.UID, mode, f.ACL),
					Reason: "POSIX ACL state is unknown or uncollected; cannot confirm write restriction", Namespace: f.MountNamespace, Evidence: ev,
				})
			default:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlPass, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "observed file.metadata and verified ACL absence confirm safe root-owned search directory", Namespace: f.MountNamespace, Evidence: ev,
				})
			}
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
			if len(res.ResourceOutcomes) >= maxResourceOutcomesPerControl {
				cov.Omitted++
				cov.Truncated = true
				cov.TruncationReason = fmt.Sprintf("capped at %d resource outcomes", maxResourceOutcomesPerControl)
				continue
			}
			cov.Evaluated++
			rid := scopedFileResourceID(snap.Host.ID, f)
			var ev []string
			if capOK && capObs.ID != "" {
				ev = append(ev, capObs.ID)
			}
			low := strings.ToLower(f.Capabilities)
			risky := strings.Contains(low, "cap_sys_admin") || strings.Contains(low, "cap_setuid") || strings.Contains(low, "cap_dac_override") || strings.Contains(low, "cap_sys_ptrace")
			switch {
			case risky:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: f.Capabilities,
					Reason: "file grants high-risk privilege-escalation Linux capability", Namespace: f.MountNamespace, Evidence: ev,
				})
			case capConflict || !capOK:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: string(capObs.State),
					Reason: "file.capability observation is missing, unobserved, or conflicting", Namespace: f.MountNamespace, Evidence: ev,
				})
			default:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlPass, Actual: f.Capabilities,
					Reason: "observed file.capability confirms no high-risk escalation capability", Namespace: f.MountNamespace, Evidence: ev,
				})
			}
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
			if len(res.ResourceOutcomes) >= maxResourceOutcomesPerControl {
				cov.Omitted++
				cov.Truncated = true
				cov.TruncationReason = fmt.Sprintf("capped at %d resource outcomes", maxResourceOutcomesPerControl)
				continue
			}
			cov.Evaluated++
			rid := scopedFileResourceID(snap.Host.ID, f)
			mode := f.Mode & 0o7777
			metaObs, metaOK, metaConflict := idx.lookupObserved(f.ID, "file.metadata")
			var ev []string
			if metaOK && metaObs.ID != "" {
				ev = append(ev, metaObs.ID)
			}
			switch {
			case mode&0o006 != 0:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: fmt.Sprintf("runtime socket mode %04o grants world read/write access", mode), Namespace: f.MountNamespace, Evidence: ev,
				})
			case mode == 0 || !metaOK || metaConflict:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o metadata_observed=%t", mode, metaOK),
					Reason: "positive file.metadata observation is missing or conflicting", Namespace: f.MountNamespace, Evidence: ev,
				})
			case f.ACL == domain.Unknown || (f.ACL == domain.Observed && len(f.ACLEntries) == 0):
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("mode=%04o acl=%s", mode, f.ACL),
					Reason: "runtime socket POSIX ACL state unknown; cannot confirm absence of ACL grant", Namespace: f.MountNamespace, Evidence: ev,
				})
			default:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlPass, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: "observed file.metadata and verified ACL absence confirm safe runtime socket permissions", Namespace: f.MountNamespace, Evidence: ev,
				})
			}
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-PKG-004":
		if len(snap.Vulnerabilities) > 0 {
			cov := &domain.ResourceCoverage{Discovered: len(snap.Vulnerabilities), Applicable: len(snap.Vulnerabilities)}
			for _, v := range snap.Vulnerabilities {
				if len(res.ResourceOutcomes) >= maxResourceOutcomesPerControl {
					cov.Omitted++
					cov.Truncated = true
					cov.TruncationReason = fmt.Sprintf("capped at %d vulnerability resource outcomes", maxResourceOutcomesPerControl)
					continue
				}
				cov.Evaluated++
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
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
}

func scopedFileResourceID(hostID string, f domain.File) string {
	return domain.Hash(hostID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), filepath.Clean(f.Path))
}
