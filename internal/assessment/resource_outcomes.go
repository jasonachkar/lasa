package assessment

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// synthesizeResourceOutcomes derives per-resource outcomes for controls whose
// evidence maps cleanly to discrete resources (files, listeners, packages,
// services, workloads/containers, identities, namespaces, storage) so an
// insecure resource is never hidden behind secure peers.
func synthesizeResourceOutcomes(spec ControlSpec, res *domain.ControlResult, snap *domain.Snapshot) {
	if snap == nil || len(res.ResourceOutcomes) > 0 {
		return
	}
	if res.Status == domain.ControlNotApplicable || res.Status == domain.ControlNotAssessed {
		return
	}
	switch spec.Domain {
	case "filesystem":
		if len(snap.Files) == 0 {
			return
		}
		affectedSet := toSet(res.Affected)
		for i, f := range snap.Files {
			if i >= 64 {
				break
			}
			st := domain.ControlPass
			reason := "file metadata within expected control boundary"
			if affectedSet[f.Path] || (res.Status == domain.ControlFail && len(affectedSet) == 0) {
				st = domain.ControlFail
				reason = res.Reason
			} else if res.Status == domain.ControlUnknown || res.Status == domain.ControlError {
				st = res.Status
				reason = res.Reason
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID:   f.ID,
				ResourceType: "file",
				ResourceName: f.Path,
				Status:       st,
				Actual:       fmt.Sprintf("mode=%04o uid=%d gid=%d", f.Mode&0o7777, f.UID, f.GID),
				Reason:       reason,
				Namespace:    f.MountNamespace,
				Evidence:     res.Evidence,
			})
		}
	case "network":
		if len(snap.Sockets) == 0 {
			return
		}
		affectedSet := toSet(res.Affected)
		for i, sock := range snap.Sockets {
			if i >= 64 {
				break
			}
			ep := fmt.Sprintf("%s://%s:%d", sock.Protocol, sock.Address, sock.Port)
			st := domain.ControlPass
			reason := "listener within expected network boundary"
			if affectedSet[ep] || affectedSet[fmt.Sprintf("%s:%d", sock.Address, sock.Port)] || (res.Status == domain.ControlFail && len(affectedSet) == 0) {
				st = domain.ControlFail
				reason = res.Reason
			} else if res.Status == domain.ControlUnknown || res.Status == domain.ControlError {
				st = res.Status
				reason = res.Reason
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID:   sock.ID,
				ResourceType: "listener",
				ResourceName: ep,
				Status:       st,
				Actual:       fmt.Sprintf("state=%s exposure=%s", sock.State, sock.Exposure),
				Reason:       reason,
				Namespace:    sock.Namespace,
				Evidence:     res.Evidence,
			})
		}
	case "services":
		if len(snap.Services) == 0 {
			return
		}
		affectedSet := toSet(res.Affected)
		for i, svc := range snap.Services {
			if i >= 64 {
				break
			}
			st := domain.ControlPass
			reason := "service unit conforms to control"
			if affectedSet[svc.Name] || (res.Status == domain.ControlFail && len(affectedSet) == 0) {
				st = domain.ControlFail
				reason = res.Reason
			} else if res.Status == domain.ControlUnknown || res.Status == domain.ControlError {
				st = res.Status
				reason = res.Reason
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID:   svc.ID,
				ResourceType: "service",
				ResourceName: svc.Name,
				Status:       st,
				Actual:       svc.Source,
				Reason:       reason,
				Evidence:     res.Evidence,
			})
		}
	case "packages":
		if len(snap.Vulnerabilities) > 0 && spec.ID == "LASA-PKG-004" {
			for i, v := range snap.Vulnerabilities {
				if i >= 64 {
					break
				}
				res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
					ResourceID:   domain.Hash(snap.Host.ID, "package", v.Package, v.InstalledVersion),
					ResourceType: "package",
					ResourceName: v.Package + "@" + v.InstalledVersion,
					Status:       domain.ControlFail,
					Actual:       fmt.Sprintf("%s (%s, runtime=%s)", v.ID, v.Severity, v.RuntimeState),
					Reason:       v.Summary,
					Evidence:     res.Evidence,
				})
			}
		}
	case "storage":
		if len(snap.Mounts) == 0 {
			return
		}
		affectedSet := toSet(res.Affected)
		for i, m := range snap.Mounts {
			if i >= 64 {
				break
			}
			st := domain.ControlPass
			reason := "mount options satisfy control"
			if affectedSet[m.Target] || (res.Status == domain.ControlFail && len(affectedSet) == 0) {
				st = domain.ControlFail
				reason = res.Reason
			} else if res.Status == domain.ControlUnknown || res.Status == domain.ControlError {
				st = res.Status
				reason = res.Reason
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID:   m.ID,
				ResourceType: "storage",
				ResourceName: m.Target,
				Status:       st,
				Actual:       strings.Join(m.Options, ","),
				Reason:       reason,
				Namespace:    m.Namespace,
				Evidence:     res.Evidence,
			})
		}
	case "container":
		if len(snap.Containers) == 0 && len(snap.Processes) == 0 {
			return
		}
		for i, ct := range snap.Containers {
			if i >= 64 {
				break
			}
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID:   ct.ID,
				ResourceType: "workload",
				ResourceName: ct.Hint,
				Status:       res.Status,
				Actual:       res.Actual,
				Reason:       res.Reason,
				Evidence:     res.Evidence,
			})
		}
	default:
		// Preserve affected resource entries explicitly for any domain.
		for _, aff := range res.Affected {
			res.ResourceOutcomes = append(res.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID:   domain.Hash(snap.Host.ID, spec.Domain, aff),
				ResourceType: spec.Domain,
				ResourceName: aff,
				Status:       res.Status,
				Actual:       res.Actual,
				Reason:       res.Reason,
				Evidence:     res.Evidence,
			})
		}
	}
}

func toSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, s := range items {
		out[s] = true
	}
	return out
}
