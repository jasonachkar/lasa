package assessment

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

const maxResourceOutcomesPerControl = 64

// evaluateResourceOutcomes performs genuine, evidence-backed per-resource
// evaluation ONLY for controls whose security semantics decompose directly to
// individual collected resources.
//
// SECURITY INVARIANT:
//   - NEVER initializes a resource to PASS by default.
//   - NEVER marks a resource PASS solely because it is absent from Affected.
//   - NEVER copies host-wide evidence IDs onto unrelated resources.
//   - Uses namespace + inode/device/arch/lifetime-scoped ResourceIDs.
//   - Explicitly records ResourceCoverage (discovered, applicable, evaluated,
//     omitted, truncated) when bounded caps apply.
func evaluateResourceOutcomes(spec ControlSpec, res *domain.ControlResult, snap *domain.Snapshot) {
	if snap == nil || len(res.ResourceOutcomes) > 0 {
		return
	}
	if res.Status == domain.ControlNotApplicable || res.Status == domain.ControlNotAssessed {
		return
	}

	// Build per-subject observation evidence index so each resource receives
	// ONLY its own supporting observations (never host-wide evidence!).
	obsBySubject := map[string][]string{}
	for _, o := range snap.Observations {
		if o.Subject != "" && o.ID != "" {
			obsBySubject[o.Subject] = append(obsBySubject[o.Subject], o.ID)
		}
	}

	switch spec.ID {
	case "LASA-FS-004":
		// Standard search directories (/usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin):
		// evaluate each file directly on its own UID, Mode, and ACL state!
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
			ev := obsBySubject[f.ID]
			switch {
			case f.UID != 0 || (mode&0o022 != 0):
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlFail, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "search directory is non-root-owned or group/world writable", Namespace: f.MountNamespace, Evidence: ev,
				})
			case f.ACL == domain.Observed && len(f.ACLEntries) == 0:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlUnknown, Actual: fmt.Sprintf("uid=%d mode=%04o acl=uncollected", f.UID, mode),
					Reason: "extended POSIX ACL present but entries were not collected; cannot confirm write restriction", Namespace: f.MountNamespace, Evidence: ev,
				})
			default:
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "directory", ResourceName: clean,
					Status: domain.ControlPass, Actual: fmt.Sprintf("uid=%d gid=%d mode=%04o", f.UID, f.GID, mode),
					Reason: "root-owned search directory without group/world write bits", Namespace: f.MountNamespace, Evidence: ev,
				})
			}
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-FS-005":
		// Dangerous file capabilities evaluated directly on each file's collected capability metadata.
		cov := &domain.ResourceCoverage{Discovered: len(snap.Files)}
		for _, f := range snap.Files {
			if f.Capabilities == "" {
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
			low := strings.ToLower(f.Capabilities)
			risky := strings.Contains(low, "cap_sys_admin") || strings.Contains(low, "cap_setuid") || strings.Contains(low, "cap_dac_override") || strings.Contains(low, "cap_sys_ptrace")
			st := domain.ControlPass
			reason := "file capabilities do not include high-risk escalation set"
			if risky {
				st = domain.ControlFail
				reason = "file grants high-risk privilege-escalation Linux capability"
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
				Status: st, Actual: f.Capabilities, Reason: reason, Namespace: f.MountNamespace, Evidence: obsBySubject[f.ID],
			})
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-FS-006":
		// Container runtime sockets evaluated directly on socket file mode bits.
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
			st := domain.ControlPass
			reason := "runtime socket is not world-readable or world-writable"
			if mode&0o006 != 0 {
				st = domain.ControlFail
				reason = fmt.Sprintf("runtime socket mode %04o grants world read/write access", mode)
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID: rid, ResourceType: "file", ResourceName: f.Path,
				Status: st, Actual: fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
				Reason: reason, Namespace: f.MountNamespace, Evidence: obsBySubject[f.ID],
			})
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}

	case "LASA-PKG-004":
		// Package vulnerabilities: emit resource outcomes ONLY for actually matched
		// vulnerable packages (or explicit UNKNOWN if VulnDB is unavailable/stale/partial).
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

	case "LASA-CTR-001", "LASA-CTR-002", "LASA-CTR-003":
		// Container process controls evaluated per-process on actual UID, Seccomp, and Capabilities.
		cov := &domain.ResourceCoverage{Discovered: len(snap.Processes)}
		for _, p := range snap.Processes {
			cov.Applicable++
			if len(res.ResourceOutcomes) >= maxResourceOutcomesPerControl {
				cov.Omitted++
				cov.Truncated = true
				cov.TruncationReason = fmt.Sprintf("capped at %d process outcomes", maxResourceOutcomesPerControl)
				continue
			}
			cov.Evaluated++
			pidNS := p.Namespaces["pid"]
			rid := domain.Hash(snap.Host.ID, "process", pidNS, fmt.Sprintf("%d:%d", p.PID, p.StartTime))
			ev := obsBySubject[p.ID]
			switch spec.ID {
			case "LASA-CTR-001":
				st := domain.ControlPass
				reason := fmt.Sprintf("process runs as non-root euid=%d", p.Identity.UID[1])
				if p.Identity.UID[1] == 0 {
					st = domain.ControlFail
					reason = "process runs as euid=0"
				}
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "process", ResourceName: fmt.Sprintf("%s(pid=%d)", p.Name, p.PID),
					Status: st, Actual: fmt.Sprintf("euid=%d", p.Identity.UID[1]), Reason: reason, Namespace: pidNS, Evidence: ev,
				})
			case "LASA-CTR-002":
				st := domain.ControlPass
				reason := fmt.Sprintf("seccomp mode %d active", p.Seccomp)
				if p.Seccomp == 0 {
					st = domain.ControlFail
					reason = "seccomp disabled (mode 0)"
				}
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "process", ResourceName: fmt.Sprintf("%s(pid=%d)", p.Name, p.PID),
					Status: st, Actual: fmt.Sprintf("seccomp=%d", p.Seccomp), Reason: reason, Namespace: pidNS, Evidence: ev,
				})
			case "LASA-CTR-003":
				capEff := p.Capabilities["CapEff"]
				if capEff == 0 {
					capEff = p.Capabilities["eff"]
				}
				st := domain.ControlPass
				reason := "no high-risk effective capabilities observed"
				const riskyCaps uint64 = (1 << 21) | (1 << 19) | (1 << 16) // CAP_SYS_ADMIN | CAP_SYS_PTRACE | CAP_SYS_MODULE
				if capEff&riskyCaps != 0 {
					st = domain.ControlFail
					reason = fmt.Sprintf("effective capability mask 0x%x includes privileged admin/ptrace/module capability", capEff)
				}
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID: rid, ResourceType: "process", ResourceName: fmt.Sprintf("%s(pid=%d)", p.Name, p.PID),
					Status: st, Actual: fmt.Sprintf("CapEff=0x%x", capEff), Reason: reason, Namespace: pidNS, Evidence: ev,
				})
			}
		}
		if cov.Applicable > 0 {
			res.ResourceCoverage = cov
		}
	}
}

func scopedFileResourceID(hostID string, f domain.File) string {
	return domain.Hash(hostID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), filepath.Clean(f.Path))
}
