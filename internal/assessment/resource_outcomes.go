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
// single shared authoritative evaluators in container_eval.go so aggregate and
// resource semantics can never diverge.
//
// SECURITY INVARIANT:
//   - NEVER initializes a resource to PASS by default.
//   - NEVER marks a resource PASS when ACL presence, mode, or capability
//     evidence is Unknown/uncollected.
//   - Uses namespace + device + inode scoped ResourceIDs.
//   - Attaches ONLY resource-specific evidence IDs for the evaluated key.
func evaluateResourceOutcomes(spec ControlSpec, res *domain.ControlResult, snap *domain.Snapshot) {
	if snap == nil || len(res.ResourceOutcomes) > 0 {
		return
	}
	if res.Status == domain.ControlNotApplicable || res.Status == domain.ControlNotAssessed {
		return
	}

	bySubj := subjectObsMap(snap)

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
			var ev []string
			if o, ok := bySubj[f.ID]["file.metadata"]; ok && o.ID != "" {
				ev = append(ev, o.ID)
			}
			switch {
			case mode == 0:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: "mode=0000 (missing metadata)",
					Reason: "file mode metadata was not collected", Namespace: f.MountNamespace, Evidence: ev,
				})
			case f.UID != 0 || (mode&0o022 != 0):
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlFail, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "search directory is non-root-owned or group/world writable", Namespace: f.MountNamespace, Evidence: ev,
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
					Reason: "root-owned search directory with verified ACL absence and no group/world write bits", Namespace: f.MountNamespace, Evidence: ev,
				})
			}
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-FS-005":
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			capObs, hasCapObs := bySubj[f.ID]["file.capability"]
			if f.Capabilities == "" && (!hasCapObs || capObs.State != domain.Unknown) {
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
			if hasCapObs && capObs.ID != "" {
				ev = append(ev, capObs.ID)
			}
			if hasCapObs && capObs.State != domain.Observed {
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: string(capObs.State),
					Reason: "file capability xattr could not be observed", Namespace: f.MountNamespace, Evidence: ev,
				})
				continue
			}
			low := strings.ToLower(f.Capabilities)
			risky := strings.Contains(low, "cap_sys_admin") || strings.Contains(low, "cap_setuid") || strings.Contains(low, "cap_dac_override") || strings.Contains(low, "cap_sys_ptrace")
			st := domain.ControlPass
			reason := "observed file capabilities do not include high-risk escalation set"
			if risky {
				st = domain.ControlFail
				reason = "file grants high-risk privilege-escalation Linux capability"
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
				Status: st, Actual: f.Capabilities, Reason: reason, Namespace: f.MountNamespace, Evidence: ev,
			})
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
			var ev []string
			if o, ok := bySubj[f.ID]["file.metadata"]; ok && o.ID != "" {
				ev = append(ev, o.ID)
			}
			switch {
			case mode == 0:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlUnknown, Actual: "mode=0000 (missing metadata)",
					Reason: "runtime socket mode metadata unavailable", Namespace: f.MountNamespace, Evidence: ev,
				})
			case mode&0o006 != 0:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
					Status: domain.ControlFail, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
					Reason: fmt.Sprintf("runtime socket mode %04o grants world read/write access", mode), Namespace: f.MountNamespace, Evidence: ev,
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
					Reason: "runtime socket has verified ACL absence and no world read/write bits", Namespace: f.MountNamespace, Evidence: ev,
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
