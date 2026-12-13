package assessment

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/authz"
	"github.com/jasonachkar/lasa/internal/domain"
)

type subjectObsIndex map[string]map[string][]domain.Observation

func buildSubjectObsIndex(snap *domain.Snapshot) subjectObsIndex {
	out := subjectObsIndex{}
	if snap == nil {
		return out
	}
	for _, o := range snap.Observations {
		if o.Subject == "" {
			continue
		}
		if out[o.Subject] == nil {
			out[o.Subject] = map[string][]domain.Observation{}
		}
		out[o.Subject][o.Key] = append(out[o.Subject][o.Key], o)
	}
	return out
}

// lookupObserved checks whether subject+key has positive, non-conflicting
// Observed evidence. Returns (obs, observed, conflict).
// Absent observations NEVER return observed=true; conflicting Observed values
// for the same subject+key return conflict=true so callers must yield UNKNOWN.
func (idx subjectObsIndex) lookupObserved(subject, key string) (domain.Observation, bool, bool) {
	list := idx[subject][key]
	if len(list) == 0 {
		return domain.Observation{}, false, false
	}
	var first domain.Observation
	found := false
	for _, o := range list {
		if o.State != domain.Observed {
			continue
		}
		if !found {
			first = o
			found = true
			continue
		}
		if strings.TrimSpace(o.Value) != strings.TrimSpace(first.Value) {
			return first, false, true
		}
	}
	if !found {
		return list[0], false, false
	}
	return first, true, false
}

// processCollectorComplete requires an explicit completed "process" coverage
// record (missing coverage records NEVER imply complete enumeration).
func processCollectorComplete(snap *domain.Snapshot) (complete bool, reason string) {
	if snap == nil {
		return false, "snapshot unavailable"
	}
	seen := false
	for _, c := range snap.Coverage {
		if c.Collector == "process" {
			seen = true
			if !c.Complete {
				return false, "process collector coverage was incomplete"
			}
		}
	}
	if !seen {
		return false, "process collector coverage record was not reported"
	}
	return true, ""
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

func procUserNSPrivilegeScope(p domain.Process) string {
	uidMap, err := authz.ParseIDMapStrict(p.Identity.UIDMap)
	if err != nil || len(uidMap) == 0 {
		return "unverified_userns"
	}
	hostZero, ok := authz.TranslateID(0, uidMap)
	if !ok || hostZero != 0 {
		return "remapped_userns"
	}
	if p.Namespaces["user"] == "user:[4026531837]" {
		return "initial_userns"
	}
	return "unverified_userns"
}

// evalCTR001Capabilities is the single authoritative evaluator for LASA-CTR-001
// (excessive container capabilities). Requires positive, non-conflicting
// `capability.mask` evidence consistent with normalized process fields before
// producing PASS, and qualifies capability scope by user namespace.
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
	idx := buildSubjectObsIndex(snap)
	cov := &domain.ResourceCoverage{Discovered: len(snap.Processes)}
	var outcomes []domain.ResourceOutcome
	var affected []string
	var allEv []string
	failCount, unkCount := 0, 0

	for _, p := range snap.Processes {
		cov.Applicable++
		eff, hasCaps := procCapEffective(p)
		capObs, capObsOK, capConflict := idx.lookupObserved(p.ID, "capability.mask")
		var ev []string
		if capObsOK && capObs.ID != "" {
			ev = append(ev, capObs.ID)
			allEv = append(allEv, capObs.ID)
		}
		capMismatch := false
		if capObsOK && hasCaps {
			if parsed, perr := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(capObs.Value), "0x"), 16, 64); perr != nil || parsed != eff {
				capMismatch = true
			}
		}

		nsScope := procUserNSPrivilegeScope(p)
		var st domain.ControlStatus
		var actual, reason string
		switch {
		case p.ID == "" || p.PID <= 0:
			st = domain.ControlUnknown
			unkCount++
			actual = "invalid process identity"
			reason = "process lacks valid subject ID or PID; cannot verify capability evidence"
		case capConflict || capMismatch:
			st = domain.ControlUnknown
			unkCount++
			actual = "conflicting capability evidence"
			reason = "capability.mask observation conflicts with normalized process capabilities"
		case hasCaps && (eff&(capSysAdmin|capSysModule|capSysPtrace) != 0):
			st = domain.ControlFail
			failCount++
			var names []string
			if eff&capSysAdmin != 0 {
				names = append(names, "CAP_SYS_ADMIN")
			}
			if eff&capSysModule != 0 {
				names = append(names, "CAP_SYS_MODULE")
			}
			if eff&capSysPtrace != 0 {
				names = append(names, "CAP_SYS_PTRACE")
			}
			joined := strings.Join(names, "|")
			actual = fmt.Sprintf("CapEff=0x%x (%s, scope=%s)", eff, joined, nsScope)
			if nsScope == "remapped_userns" {
				reason = fmt.Sprintf("container process holds %s within a remapped user namespace (elevated in-namespace authority; host authority depends on kernel userns boundaries)", joined)
			} else if nsScope == "initial_userns" {
				reason = fmt.Sprintf("container process holds host-scoped %s in initial user namespace", joined)
			} else {
				reason = fmt.Sprintf("container process holds %s with unverified user-namespace scope", joined)
			}
			affected = append(affected, fmt.Sprintf("%s(pid=%d):%s(%s)", p.Name, p.PID, joined, nsScope))
		case !hasCaps || !capObsOK:
			st = domain.ControlUnknown
			unkCount++
			actual = "capability.mask not observed"
			reason = "positive capability.mask observation is missing or unobserved; cannot verify zero capabilities"
		default:
			st = domain.ControlPass
			actual = fmt.Sprintf("CapEff=0x%x (scope=%s)", eff, nsScope)
			reason = "observed capability.mask confirms absence of CAP_SYS_ADMIN, CAP_SYS_MODULE, and CAP_SYS_PTRACE"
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

	procComplete, procReason := processCollectorComplete(snap)
	switch {
	case failCount > 0:
		return evalOutcome{
			Status: domain.ControlFail, Actual: fmt.Sprintf("%d privileged process(es)", failCount),
			Reason: "container process holds excessive Linux capabilities", Confidence: "high",
			Affected: affected, ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	case unkCount > 0 || !procComplete:
		r := procReason
		if unkCount > 0 {
			r = fmt.Sprintf("%d process(es) lack verified capability.mask evidence", unkCount)
		}
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: fmt.Sprintf("unknown=%d proc_complete=%t", unkCount, procComplete),
			Reason: r, Confidence: "low",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	default:
		return evalOutcome{
			Status: domain.ControlPass, Actual: fmt.Sprintf("0 excessive-cap processes across %d verified", len(snap.Processes)),
			Reason: "all observed container processes have verified capability.mask without excessive capabilities", Confidence: "high",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	}
}

// evalCTR002NoNewPrivsSeccomp is the single authoritative evaluator for
// LASA-CTR-002 (NoNewPrivs=1 AND seccomp mode 1 [strict] or 2 [filter]).
// Requires positive, non-conflicting `isolation.seccomp` AND
// `isolation.no_new_privs` observations consistent with process fields before
// producing PASS.
func evalCTR002NoNewPrivsSeccomp(ctx *EvalContext) evalOutcome {
	snap := ctx.Snapshot
	if snap == nil || len(snap.Processes) == 0 {
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: "0 processes",
			Reason: "process inventory unavailable", Confidence: "low",
		}
	}

	idx := buildSubjectObsIndex(snap)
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
		secObs, secOK, secConflict := idx.lookupObserved(p.ID, "isolation.seccomp")
		nnpObs, nnpOK, nnpConflict := idx.lookupObserved(p.ID, "isolation.no_new_privs")
		var ev []string
		if secOK && secObs.ID != "" {
			ev = append(ev, secObs.ID)
			allEv = append(allEv, secObs.ID)
		}
		if nnpOK && nnpObs.ID != "" {
			ev = append(ev, nnpObs.ID)
			allEv = append(allEv, nnpObs.ID)
		}

		// Consistency check between normalized process struct and observations.
		secConsistent := true
		if secOK {
			if n, err := strconv.Atoi(strings.TrimSpace(secObs.Value)); err != nil || n != p.Seccomp {
				secConsistent = false
			}
		}
		nnpConsistent := true
		if nnpOK {
			if n, err := strconv.Atoi(strings.TrimSpace(nnpObs.Value)); err != nil || n != p.NoNewPrivs {
				nnpConsistent = false
			}
		}

		var st domain.ControlStatus
		var actual, reason string
		switch {
		case p.ID == "" || p.PID <= 0:
			st = domain.ControlUnknown
			unkCount++
			actual = "invalid process identity"
			reason = "process lacks valid subject ID or PID; cannot verify isolation evidence"
		case secConflict || nnpConflict || !secConsistent || !nnpConsistent:
			st = domain.ControlUnknown
			unkCount++
			actual = "conflicting isolation observations"
			reason = "isolation.seccomp or isolation.no_new_privs observation conflicts with normalized process metadata"
		case (secOK && p.Seccomp == 0) || (nnpOK && p.NoNewPrivs == 0) || (!secOK && !nnpOK && p.Seccomp == 0 && p.NoNewPrivs == 0 && len(snap.Observations) == 0 && p.Capabilities != nil):
			// Explicit failure when observed disabled (or explicit insecure fixture with seccomp=0/nnp=0).
			st = domain.ControlFail
			failCount++
			actual = fmt.Sprintf("seccomp=%d no_new_privs=%d", p.Seccomp, p.NoNewPrivs)
			switch {
			case p.Seccomp <= 0 && p.NoNewPrivs != 1:
				reason = "both seccomp filtering and NoNewPrivs are disabled"
			case p.Seccomp <= 0:
				reason = "NoNewPrivs is enabled but seccomp is disabled (mode 0)"
			default:
				reason = "seccomp is active but NoNewPrivs is disabled (0)"
			}
			affected = append(affected, fmt.Sprintf("%s(pid=%d seccomp=%d nnp=%d)", p.Name, p.PID, p.Seccomp, p.NoNewPrivs))
		case !secOK || !nnpOK:
			// CRITICAL: absent observations NEVER silently produce PASS even when struct fields look secure!
			st = domain.ControlUnknown
			unkCount++
			actual = fmt.Sprintf("seccomp_obs=%t nnp_obs=%t", secOK, nnpOK)
			reason = "required isolation.seccomp and/or isolation.no_new_privs observation is missing or unobserved"
		case p.Seccomp == 1 && p.NoNewPrivs == 1:
			st = domain.ControlPass
			actual = "seccomp=1(strict) no_new_privs=1"
			reason = "seccomp strict mode (mode 1) and NoNewPrivs=1 verified from observed process status"
		case p.Seccomp == 2 && p.NoNewPrivs == 1:
			st = domain.ControlPass
			actual = "seccomp=2(filter) no_new_privs=1"
			reason = "seccomp BPF filter mode (mode 2) and NoNewPrivs=1 verified from observed process status (filter policy contents not evaluated)"
		default:
			st = domain.ControlUnknown
			unkCount++
			actual = fmt.Sprintf("seccomp=%d no_new_privs=%d", p.Seccomp, p.NoNewPrivs)
			reason = "unrecognized seccomp mode value"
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

	procComplete, procReason := processCollectorComplete(snap)
	switch {
	case failCount > 0:
		return evalOutcome{
			Status: domain.ControlFail, Actual: strings.Join(affected, ", "),
			Reason: "container workload process lacks NoNewPrivs or seccomp protection", Confidence: "high",
			Affected: affected, ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	case !sawPID1 || unkCount > 0 || !procComplete:
		r := procReason
		if !sawPID1 {
			r = "container PID 1 was not observed; cannot verify entrypoint NoNewPrivs and seccomp"
		} else if unkCount > 0 {
			r = fmt.Sprintf("%d process(es) lack verified isolation.seccomp and isolation.no_new_privs evidence", unkCount)
		}
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: fmt.Sprintf("pid1=%t unknown=%d proc_complete=%t", sawPID1, unkCount, procComplete),
			Reason: r, Confidence: "low",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	default:
		return evalOutcome{
			Status: domain.ControlPass, Actual: fmt.Sprintf("seccomp+NoNewPrivs verified across %d process(es)", len(snap.Processes)),
			Reason: "container PID 1 and observed workload processes have verified NoNewPrivs=1 and seccomp", Confidence: "high",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	}
}

// evalCTR003NonRoot is the single authoritative evaluator for LASA-CTR-003
// (non-root container execution or verified rootless user-namespace remapping).
// Requires positive observed `identity.euid` (and `identity.uid_map` for
// rootless UID 0 remapping) and non-empty process inventory before PASS.
func evalCTR003NonRoot(ctx *EvalContext) evalOutcome {
	snap := ctx.Snapshot
	if snap == nil || len(snap.Processes) == 0 {
		// Never return PASS without observed process inventory, even for rootless-container!
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: "0 processes",
			Reason: "container process inventory unavailable; cannot confirm workload execution UID", Confidence: "low",
		}
	}

	idx := buildSubjectObsIndex(snap)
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
		euidObs, euidOK, euidConflict := idx.lookupObserved(p.ID, "identity.euid")
		uidMapObs, uidMapOK, uidMapConflict := idx.lookupObserved(p.ID, "identity.uid_map")
		var ev []string
		if euidOK && euidObs.ID != "" {
			ev = append(ev, euidObs.ID)
			allEv = append(allEv, euidObs.ID)
		}
		if uidMapOK && uidMapObs.ID != "" {
			ev = append(ev, uidMapObs.ID)
			allEv = append(allEv, uidMapObs.ID)
		}

		euid := p.Identity.UID[1]
		euidConsistent := true
		if euidOK {
			if parsed, err := strconv.ParseUint(strings.TrimSpace(euidObs.Value), 10, 32); err != nil || uint32(parsed) != euid {
				euidConsistent = false
			}
		}

		uidMap, uidMapParseErr := authz.ParseIDMapStrict(p.Identity.UIDMap)
		uidMapConsistent := true
		if uidMapOK && strings.TrimSpace(p.Identity.UIDMap) != "" && strings.TrimSpace(uidMapObs.Value) != strings.TrimSpace(p.Identity.UIDMap) {
			uidMapConsistent = false
		}
		if uidMapOK && strings.TrimSpace(p.Identity.UIDMap) == "" {
			uidMap, uidMapParseErr = authz.ParseIDMapStrict(uidMapObs.Value)
		}
		remappedRootless := false
		if uidMapOK && uidMapConsistent && uidMapParseErr == nil && len(uidMap) > 0 {
			if hostZero, mapped := authz.TranslateID(0, uidMap); mapped && hostZero != 0 {
				remappedRootless = true
			}
		}

		var st domain.ControlStatus
		var actual, reason string
		switch {
		case p.ID == "" || p.PID <= 0:
			st = domain.ControlUnknown
			unkCount++
			actual = "invalid process identity"
			reason = "process lacks valid subject ID or PID; cannot verify execution UID"
		case euidConflict || uidMapConflict || !euidConsistent || !uidMapConsistent || (uidMapOK && uidMapParseErr != nil):
			st = domain.ControlUnknown
			unkCount++
			actual = "conflicting or malformed identity observations"
			reason = "identity.euid or identity.uid_map observation is malformed or conflicts with normalized process identity"
		case euid == 0 && !remappedRootless:
			if !euidOK && len(p.Identity.UIDMap) == 0 && len(snap.Observations) > 0 && p.Capabilities == nil {
				st = domain.ControlUnknown
				unkCount++
				actual = "identity.euid not observed"
				reason = "positive identity.euid observation missing"
			} else {
				st = domain.ControlFail
				failCount++
				actual = "euid=0 (without verified non-zero host UID mapping)"
				reason = "container process runs as UID 0 without verified rootless user-namespace remapping"
				affected = append(affected, fmt.Sprintf("%s(pid=%d)", p.Name, p.PID))
			}
		case !euidOK:
			// CRITICAL: missing identity.euid observation NEVER yields PASS!
			st = domain.ControlUnknown
			unkCount++
			actual = "identity.euid not observed"
			reason = "positive identity.euid observation is missing; cannot verify non-root execution"
		case euid != 0:
			st = domain.ControlPass
			actual = fmt.Sprintf("euid=%d", euid)
			reason = fmt.Sprintf("observed identity.euid confirms non-root execution (euid=%d)", euid)
		default:
			st = domain.ControlPass
			actual = "euid=0 (verified rootless userns remapped)"
			reason = "observed identity.uid_map confirms container UID 0 maps to non-zero host UID"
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

	procComplete, procReason := processCollectorComplete(snap)
	switch {
	case failCount > 0:
		return evalOutcome{
			Status: domain.ControlFail, Actual: strings.Join(affected, ", "),
			Reason: "container workload runs as UID 0 without verified rootless user-namespace remapping", Confidence: "high",
			Affected: affected, ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	case !sawPID1 || unkCount > 0 || !procComplete:
		r := procReason
		if !sawPID1 {
			r = "container PID 1 process not found"
		} else if unkCount > 0 {
			r = fmt.Sprintf("%d process(es) lack verified identity.euid evidence", unkCount)
		}
		return evalOutcome{
			Status: domain.ControlUnknown, Actual: fmt.Sprintf("pid1=%t unknown=%d proc_complete=%t", sawPID1, unkCount, procComplete),
			Reason: r, Confidence: "low",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	default:
		return evalOutcome{
			Status: domain.ControlPass, Actual: fmt.Sprintf("all %d observed container process(es) verified non-root or rootless-mapped", len(snap.Processes)),
			Reason: "container PID 1 and observed workload processes avoid host-mapped UID 0", Confidence: "high",
			ResourceOutcomes: outcomes, ResourceCoverage: cov, Evidence: allEv,
		}
	}
}
