package assessment

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/authz"
	"github.com/jasonachkar/lasa/internal/domain"
)

func processCollectorIncomplete(snap *domain.Snapshot) bool {
	if snap == nil {
		return true
	}
	for _, c := range snap.Coverage {
		if c.Collector == "process" && !c.Complete {
			return true
		}
	}
	return false
}

func subjectObsMap(snap *domain.Snapshot) map[string]map[string]domain.Observation {
	out := map[string]map[string]domain.Observation{}
	if snap == nil {
		return out
	}
	for _, o := range snap.Observations {
		if o.Subject == "" {
			continue
		}
		if out[o.Subject] == nil {
			out[o.Subject] = map[string]domain.Observation{}
		}
		if prev, ok := out[o.Subject][o.Key]; !ok || (prev.State != domain.Observed && o.State == domain.Observed) {
			out[o.Subject][o.Key] = o
		}
	}
	return out
}

func scopedProcResourceID(hostID string, p domain.Process) string {
	return domain.Hash(hostID, "process", p.Namespaces["pid"], fmt.Sprintf("%d:%d", p.PID, p.StartTime))
}

func procCapEffective(p domain.Process) (uint64, bool) {
	if p.Capabilities == nil {
		return 0, false
	}
	if v, ok := p.Capabilities["CapEff"]; ok {
		return v, true
	}
	if v, ok := p.Capabilities["eff"]; ok {
		return v, true
	}
	return 0, false
}

// evalCTR001Capabilities is the single authoritative evaluator for LASA-CTR-001
// (excessive container capabilities), producing consistent aggregate and
// per-process ResourceOutcomes. Missing capability metadata yields UNKNOWN,
// never PASS; non-root processes holding excessive capabilities FAIL.
func evalCTR001Capabilities(ctx *EvalContext) evalOutcome {
	snap := ctx.Snapshot
	if snap == nil || len(snap.Processes) == 0 {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "0 processes",
			Reason:     "process inventory unavailable; cannot verify container capability bounds",
			Confidence: "low",
		}
	}

	const (
		capSysModule uint64 = 1 << 16
		capSysPtrace uint64 = 1 << 19
		capSysAdmin  uint64 = 1 << 21
	)
	bySubj := subjectObsMap(snap)
	cov := &domain.ResourceCoverage{Discovered: len(snap.Processes)}
	var outcomes []domain.ResourceOutcome
	var affected []string
	var allEv []string
	failCount, unkCount := 0, 0

	for _, p := range snap.Processes {
		cov.Applicable++
		eff, hasCaps := procCapEffective(p)
		ev := []string{}
		if o, ok := bySubj[p.ID]["capability.mask"]; ok && o.State == domain.Observed && o.ID != "" {
			ev = append(ev, o.ID)
			allEv = append(allEv, o.ID)
		}
		var st domain.ControlStatus
		var actual, reason string
		switch {
		case !hasCaps:
			st = domain.ControlUnknown
			unkCount++
			actual = "capabilities not collected"
			reason = "process capability mask unavailable; missing metadata never proves zero capabilities"
		case eff&capSysAdmin != 0:
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("CapEff=0x%x (CAP_SYS_ADMIN)", eff)
			reason = "container process holds CAP_SYS_ADMIN host-escape capability"
			affected = append(affected, fmt.Sprintf("%s(pid=%d):CAP_SYS_ADMIN", p.Name, p.PID))
		case eff&capSysModule != 0:
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("CapEff=0x%x (CAP_SYS_MODULE)", eff)
			reason = "container process holds CAP_SYS_MODULE capability"
			affected = append(affected, fmt.Sprintf("%s(pid=%d):CAP_SYS_MODULE", p.Name, p.PID))
		case eff&capSysPtrace != 0:
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("CapEff=0x%x (CAP_SYS_PTRACE)", eff)
			reason = "container process holds CAP_SYS_PTRACE capability"
			affected = append(affected, fmt.Sprintf("%s(pid=%d):CAP_SYS_PTRACE", p.Name, p.PID))
		default:
			st = domain.ControlPass
			actual = fmt.Sprintf("CapEff=0x%x", eff)
			reason = "no CAP_SYS_ADMIN, CAP_SYS_MODULE, or CAP_SYS_PTRACE in observed effective capabilities"
		}
		if len(outcomes) < maxResourceOutcomesPerControl {
			cov.Evaluated++
			outcomes = append(outcomes, domain.ResourceOutcome{
				ResourceID:   scopedProcResourceID(snap.Host.ID, p),
				ResourceType: "process",
				ResourceName: fmt.Sprintf("%s(pid=%d)", p.Name, p.PID),
				Status:       st,
				Actual:       actual,
				Reason:       reason,
				Namespace:    p.Namespaces["user"],
				Evidence:     ev,
			})
		} else {
			cov.Omitted++
			cov.Truncated = true
			cov.TruncationReason = fmt.Sprintf("capped at %d process outcomes", maxResourceOutcomesPerControl)
		}
	}

	switch {
	case failCount > 0:
		return evalOutcome{
			Status: domain.ControlFail, Actual: fmt.Sprintf("%d privileged process(es)", failCount),
			Reason: "container process holds excessive host-escape capabilities", Confidence: "high",
			Affected: affected, ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	case unkCount > 0 || processCollectorIncomplete(snap):
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: fmt.Sprintf("%d process(es) missing capability metadata", unkCount),
			Reason: "incomplete process enumeration or missing capability metadata prevents confirming absence of privileged capabilities", Confidence: "low",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	default:
		return evalOutcome{
			Status: domain.ControlPass, Actual: fmt.Sprintf("0 privileged processes across %d evaluated", len(snap.Processes)),
			Reason: "no observed container process holds CAP_SYS_ADMIN, CAP_SYS_MODULE, or CAP_SYS_PTRACE", Confidence: "high",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	}
}

// evalCTR002NoNewPrivsSeccomp is the single authoritative evaluator for
// LASA-CTR-002 (both NoNewPrivs=1 AND seccomp enabled on container workload
// processes, requiring PID 1 to be observed and complete process coverage).
func evalCTR002NoNewPrivsSeccomp(ctx *EvalContext) evalOutcome {
	snap := ctx.Snapshot
	if snap == nil || len(snap.Processes) == 0 {
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: "0 processes",
			Reason: "process inventory unavailable", Confidence: "low",
		}
	}

	bySubj := subjectObsMap(snap)
	cov := &domain.ResourceCoverage{Discovered: len(snap.Processes)}
	var outcomes []domain.ResourceOutcome
	var affected []string
	var allEv []string
	failCount, unkCount := 0, 0
	sawPID1 := false

	for _, p := range snap.Processes {
		cov.Applicable++
		if p.PID == 1 {
			sawPID1 = true
		}
		ev := []string{}
		secObs, hasSecObs := bySubj[p.ID]["isolation.seccomp"]
		nnpObs, hasNNPObs := bySubj[p.ID]["isolation.no_new_privs"]
		if hasSecObs && secObs.ID != "" {
			ev = append(ev, secObs.ID)
			allEv = append(allEv, secObs.ID)
		}
		if hasNNPObs && nnpObs.ID != "" {
			ev = append(ev, nnpObs.ID)
			allEv = append(allEv, nnpObs.ID)
		}

		// Determine explicit states for seccomp and NoNewPrivs.
		secUnknown := hasSecObs && secObs.State != domain.Observed
		nnpUnknown := hasNNPObs && nnpObs.State != domain.Observed
		var st domain.ControlStatus
		var actual, reason string
		switch {
		case secUnknown || nnpUnknown:
			st = domain.ControlUnknown
			unkCount++
			actual = fmt.Sprintf("seccomp=%d(state=%s) no_new_privs=%d(state=%s)", p.Seccomp, secObs.State, p.NoNewPrivs, nnpObs.State)
			reason = "seccomp or NoNewPrivs metadata was not observed for this process"
		case p.Seccomp <= 0 && p.NoNewPrivs != 1:
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("seccomp=%d no_new_privs=%d", p.Seccomp, p.NoNewPrivs)
			reason = "both seccomp filtering and NoNewPrivs are disabled"
			affected = append(affected, fmt.Sprintf("%s(pid=%d seccomp=%d nnp=%d)", p.Name, p.PID, p.Seccomp, p.NoNewPrivs))
		case p.Seccomp <= 0:
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("seccomp=%d no_new_privs=%d", p.Seccomp, p.NoNewPrivs)
			reason = "NoNewPrivs is enabled but seccomp filtering is disabled (mode 0)"
			affected = append(affected, fmt.Sprintf("%s(pid=%d seccomp=0)", p.Name, p.PID))
		case p.NoNewPrivs != 1:
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("seccomp=%d no_new_privs=%d", p.Seccomp, p.NoNewPrivs)
			reason = "seccomp is enabled but NoNewPrivs is disabled (0)"
			affected = append(affected, fmt.Sprintf("%s(pid=%d nnp=0)", p.Name, p.PID))
		default:
			st = domain.ControlPass
			actual = fmt.Sprintf("seccomp=%d no_new_privs=%d", p.Seccomp, p.NoNewPrivs)
			reason = "both seccomp filtering and NoNewPrivs=1 are active"
		}

		if len(outcomes) < maxResourceOutcomesPerControl {
			cov.Evaluated++
			outcomes = append(outcomes, domain.ResourceOutcome{
				ResourceID:   scopedProcResourceID(snap.Host.ID, p),
				ResourceType: "process",
				ResourceName: fmt.Sprintf("%s(pid=%d)", p.Name, p.PID),
				Status:       st,
				Actual:       actual,
				Reason:       reason,
				Namespace:    p.Namespaces["pid"],
				Evidence:     ev,
			})
		} else {
			cov.Omitted++
			cov.Truncated = true
			cov.TruncationReason = fmt.Sprintf("capped at %d process outcomes", maxResourceOutcomesPerControl)
		}
	}

	switch {
	case failCount > 0:
		return evalOutcome{
			Status: domain.ControlFail, Actual: strings.Join(affected, ", "),
			Reason: "container workload process lacks NoNewPrivs or seccomp filtering", Confidence: "high",
			Affected: affected, ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	case !sawPID1 || unkCount > 0 || processCollectorIncomplete(snap):
		r := "incomplete process enumeration or unobserved isolation metadata"
		if !sawPID1 {
			r = "container PID 1 was not observed; cannot verify entrypoint NoNewPrivs and seccomp"
		}
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: fmt.Sprintf("pid1_observed=%t unknown=%d", sawPID1, unkCount),
			Reason: r, Confidence: "low",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	default:
		return evalOutcome{
			Status: domain.ControlPass, Actual: fmt.Sprintf("seccomp+NoNewPrivs active across %d process(es)", len(snap.Processes)),
			Reason: "container PID 1 and observed workload processes enforce NoNewPrivs=1 and seccomp", Confidence: "high",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	}
}

// evalCTR003NonRoot is the single authoritative evaluator for LASA-CTR-003
// (non-root container execution or verified rootless user-namespace remapping).
func evalCTR003NonRoot(ctx *EvalContext) evalOutcome {
	snap := ctx.Snapshot
	if snap == nil || len(snap.Processes) == 0 {
		if ctx.env() == "rootless-container" {
			return evalOutcome{
				Status: domain.ControlPass, Actual: "rootless-container",
				Reason: "container runs inside a non-host-root user namespace", Confidence: "high",
			}
		}
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: "PID 1 not observed",
			Reason: "container process inventory unavailable", Confidence: "low",
		}
	}

	bySubj := subjectObsMap(snap)
	cov := &domain.ResourceCoverage{Discovered: len(snap.Processes)}
	var outcomes []domain.ResourceOutcome
	var affected []string
	var allEv []string
	failCount, unkCount := 0, 0
	sawPID1 := false
	isRootlessEnv := ctx.env() == "rootless-container"

	for _, p := range snap.Processes {
		cov.Applicable++
		if p.PID == 1 {
			sawPID1 = true
		}
		ev := []string{}
		if o, ok := bySubj[p.ID]["identity.euid"]; ok && o.State == domain.Observed && o.ID != "" {
			ev = append(ev, o.ID)
			allEv = append(allEv, o.ID)
		}
		euid := p.Identity.UID[1]
		uidMap := authz.ParseIDMap(p.Identity.UIDMap)
		remappedRootless := isRootlessEnv
		if len(uidMap) > 0 {
			if hostZero, mapped := authz.TranslateID(0, uidMap); mapped && hostZero != 0 {
				remappedRootless = true
			}
		}

		var st domain.ControlStatus
		var actual, reason string
		switch {
		case euid != 0:
			st = domain.ControlPass
			actual = fmt.Sprintf("euid=%d", euid)
			reason = fmt.Sprintf("process runs as non-root euid=%d", euid)
		case remappedRootless:
			st = domain.ControlPass
			actual = "euid=0 (rootless userns remapped)"
			reason = "container UID 0 is remapped to non-zero host UID via user namespace"
		default:
			st = domain.ControlFail
			failCount++
			actual = "euid=0 (host-mapped or unverified userns)"
			reason = "container process runs as UID 0 without verified rootless user-namespace remapping"
			affected = append(affected, fmt.Sprintf("%s(pid=%d)", p.Name, p.PID))
		}

		if len(outcomes) < maxResourceOutcomesPerControl {
			cov.Evaluated++
			outcomes = append(outcomes, domain.ResourceOutcome{
				ResourceID:   scopedProcResourceID(snap.Host.ID, p),
				ResourceType: "process",
				ResourceName: fmt.Sprintf("%s(pid=%d)", p.Name, p.PID),
				Status:       st,
				Actual:       actual,
				Reason:       reason,
				Namespace:    p.Namespaces["user"],
				Evidence:     ev,
			})
		} else {
			cov.Omitted++
			cov.Truncated = true
			cov.TruncationReason = fmt.Sprintf("capped at %d process outcomes", maxResourceOutcomesPerControl)
		}
	}

	switch {
	case failCount > 0:
		return evalOutcome{
			Status: domain.ControlFail, Actual: strings.Join(affected, ", "),
			Reason: "container workload runs as UID 0 without verified user-namespace remapping", Confidence: "high",
			Affected: affected, ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	case !sawPID1 || unkCount > 0 || processCollectorIncomplete(snap):
		r := "incomplete process enumeration prevents confirming non-root container execution"
		if !sawPID1 {
			r = "container PID 1 process not found"
		}
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: fmt.Sprintf("pid1_observed=%t", sawPID1),
			Reason: r, Confidence: "low",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	default:
		return evalOutcome{
			Status: domain.ControlPass, Actual: fmt.Sprintf("all %d observed container process(es) non-root or rootless-mapped", len(snap.Processes)),
			Reason: "container PID 1 and workload processes avoid host-mapped UID 0", Confidence: "high",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	}
}
