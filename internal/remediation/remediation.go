// Package remediation implements LASA's genuine counterfactual remediation
// simulation engine, resource-specific verification classifier, and strictly
// separated, explicitly authorized low-risk controlled remediation lifecycle.
//
// SECURITY INVARIANT: Simulate, BuildPlan, and Verify NEVER modify host files,
// firewall rules, services, or packages. Only the explicitly invoked,
// host-bound, approved Executor performs allowlisted reversible operations.
package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
)

const PlanSchemaVersion = "lasa.remediation-plan/v1"

// Supported low-risk reversible remediation operation allowlist.
const (
	OpChmodFile          = "chmod_file"
	OpChmodDir           = "chmod_dir"
	OpSysctlWrite        = "sysctl_write"
	OpRecommendationOnly = "recommendation_only"
)

// Counterfactual outcome classifications.
const (
	OutcomePredictedImprovement = "predicted_improvement"
	OutcomePartiallyAddressed   = "partially_addressed"
	OutcomeNoImprovement        = "no_modeled_improvement"
	OutcomeUnknownImpact        = "unknown_impact"
	OutcomePotentialRegression  = "potential_regression"
)

// Remediation verification classifications (Section 45).
const (
	VerifyFixed                 = "verified_fixed"
	VerifyPartiallyFixed        = "partially_fixed"
	VerifyStillFailing          = "still_failing"
	VerifyUnknownLostVisibility = "unknown_lost_visibility"
	VerifyRegressed             = "regressed"
	VerifyNewIssueIntroduced    = "new_issue_introduced"
)

// Plan summarizes prioritized, resource-specific remediation actions and
// counterfactual simulation results computed from a Snapshot.
type Plan struct {
	Schema              string    `json:"schema"`
	HostID              string    `json:"host_id"`
	Baseline            string    `json:"baseline,omitempty"`
	SnapshotScanID      string    `json:"snapshot_scan_id,omitempty"`
	SnapshotCompletedAt time.Time `json:"snapshot_completed_at,omitempty"`
	CreatedAt           time.Time `json:"created_at,omitempty"`
	ExpiresAt           time.Time `json:"expires_at,omitempty"`
	TotalFailures       int       `json:"total_failures"`
	TotalFindings       int       `json:"total_findings"`
	PlanDigest          string    `json:"plan_digest,omitempty"`
	Actions             []Action  `json:"actions"`
}

// CounterfactualResult captures the before/after delta obtained by cloning the
// evidence snapshot, applying a hypothetical state transition, rebuilding the
// trust graph, and re-evaluating security controls.
type CounterfactualResult struct {
	Outcome              string   `json:"outcome"`
	ControlsBeforeFail   int      `json:"controls_before_fail"`
	ControlsAfterFail    int      `json:"controls_after_fail"`
	ControlsBeforePass   int      `json:"controls_before_pass"`
	ControlsAfterPass    int      `json:"controls_after_pass"`
	ControlsResolved     []string `json:"controls_resolved,omitempty"`
	ControlsStillFailing []string `json:"controls_still_failing,omitempty"`
	ControlsRegressed    []string `json:"controls_regressed,omitempty"`
	AuthzWriteEdgesDelta int      `json:"authz_write_edges_delta,omitempty"`
	Summary              string   `json:"summary"`
}

// Action describes one typed, resource-specific remediation step.
type Action struct {
	ID                   string                `json:"id"`
	ControlID            string                `json:"control_id,omitempty"`
	Domain               string                `json:"domain"`
	Title                string                `json:"title"`
	TargetResource       string                `json:"target_resource"`
	ResourceType         string                `json:"resource_type"` // file, directory, sysctl, config, service, firewall, ssh, pam, package, boot, storage, mac
	Operation            string                `json:"operation"`     // chmod_file, chmod_dir, sysctl_write, recommendation_only
	Executable           bool                  `json:"executable"`
	RecommendationOnly   bool                  `json:"recommendation_only"`
	RiskTier             string                `json:"risk_tier"` // low, medium, high
	CurrentState         string                `json:"current_state,omitempty"`
	ProposedState        string                `json:"proposed_state,omitempty"`
	ExpectedInode        uint64                `json:"expected_inode,omitempty"`
	ExpectedDevice       uint64                `json:"expected_device,omitempty"`
	ExpectedBeforeMode   uint32                `json:"expected_before_mode,omitempty"`
	ProposedMode         uint32                `json:"proposed_mode,omitempty"`
	TargetObsKey         string                `json:"target_obs_key,omitempty"`
	ProposedObsValue     string                `json:"proposed_obs_value,omitempty"`
	Preconditions        []string              `json:"preconditions,omitempty"`
	RequiredPrivilege    string                `json:"required_privilege,omitempty"`
	Platform             string                `json:"platform"`
	Dependencies         []string              `json:"dependencies,omitempty"`
	Conflicts            []string              `json:"conflicts,omitempty"`
	Reversible           bool                  `json:"reversible"`
	RestartRequired      bool                  `json:"restart_required"`
	BlastRadius          string                `json:"blast_radius"` // low, medium, high
	ImpactScore          int                   `json:"impact_score"`
	ControlsResolved     []string              `json:"controls_resolved,omitempty"`
	FindingsResolved     []string              `json:"findings_resolved,omitempty"`
	MandatoryResolved    int                   `json:"mandatory_resolved"`
	Counterfactual       *CounterfactualResult `json:"counterfactual,omitempty"`
	VerificationEvidence []string              `json:"verification_evidence,omitempty"`
	RemediationGuidance  string                `json:"remediation_guidance"`
	VerificationCommand  string                `json:"verification_command,omitempty"`
}

// ComputeDigest computes a deterministic SHA-256 digest over the plan payload
// (excluding PlanDigest itself) for tamper detection and explicit approval binding.
func (p Plan) ComputeDigest() (string, error) {
	copyPlan := p
	copyPlan.PlanDigest = ""
	raw, err := json.Marshal(copyPlan)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Simulate builds a typed, resource-specific remediation plan from snap and
// runs genuine counterfactual simulations (cloning the evidence snapshot,
// applying hypothetical state transitions, rebuilding the trust graph, and
// re-evaluating controls) without ever mutating snap or the host.
func Simulate(snap *domain.Snapshot) Plan {
	now := time.Now().UTC()
	p := Plan{
		Schema:    PlanSchemaVersion,
		CreatedAt: now,
		ExpiresAt: now.Add(24 * time.Hour),
	}
	if snap == nil {
		return p
	}
	p.HostID = snap.Host.ID
	p.SnapshotScanID = snap.ScanID
	p.SnapshotCompletedAt = snap.Completed
	if snap.Assessment != nil {
		p.Baseline = snap.Assessment.Baseline
	}

	// Count total failures and unsuppressed findings.
	for _, c := range snap.ControlResults {
		if c.Status == domain.ControlFail {
			p.TotalFailures++
		}
	}
	for _, f := range snap.Findings {
		if !f.Suppressed {
			p.TotalFindings++
		}
	}

	// 1. Generate typed low-risk reversible file/directory permission actions from actual Files.
	seenActionID := map[string]bool{}
	for _, f := range snap.Files {
		mode := f.Mode & 0o7777
		isDir := f.Kind == "directory" || (f.Mode&0o170000 == 0o040000)
		isSensitive := f.Kind == "sudoers" || f.Kind == "service_config" || f.Kind == "authorized_keys" || f.Kind == "cron" || f.Kind == "pam" || f.Kind == "runtime_socket"
		isSearchDir := f.Path == "/usr/bin" || f.Path == "/usr/sbin" || f.Path == "/usr/local/bin" || f.Path == "/usr/local/sbin"
		if isDir && isSearchDir && (mode&0o022 != 0) {
			proposed := mode &^ 0o022
			act := Action{
				ID:                   "REM-DIR-" + domain.Hash(f.Path)[:8],
				ControlID:            "LASA-FS-004",
				Domain:               "filesystem",
				Title:                fmt.Sprintf("Remove group/world write bits on search directory %s (%04o -> %04o)", f.Path, mode, proposed),
				TargetResource:       f.Path,
				ResourceType:         "directory",
				Operation:            OpChmodDir,
				Executable:           true,
				RecommendationOnly:   false,
				RiskTier:             "low",
				CurrentState:         fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
				ProposedState:        fmt.Sprintf("mode=%04o", proposed),
				ExpectedInode:        f.Inode,
				ExpectedDevice:       f.Device,
				ExpectedBeforeMode:   mode,
				ProposedMode:         proposed,
				Preconditions:        []string{"inode and device match snapshot", "target is not a symlink", "current mode matches snapshot"},
				RequiredPrivilege:    "root or directory owner",
				Platform:             "linux",
				Reversible:           true,
				RestartRequired:      false,
				BlastRadius:          "low",
				VerificationEvidence: []string{"file.metadata:" + f.Path},
				RemediationGuidance:  fmt.Sprintf("chmod %04o %s", proposed, f.Path),
				VerificationCommand:  fmt.Sprintf("stat -c '%%a %%U:%%G' %s", f.Path),
			}
			if !seenActionID[act.ID] {
				seenActionID[act.ID] = true
				act.Counterfactual = SimulateCounterfactual(snap, act)
				act.ControlsResolved = act.Counterfactual.ControlsResolved
				act.ImpactScore = computeActionScore(act, snap)
				p.Actions = append(p.Actions, act)
			}
		} else if !isDir && isSensitive && (mode&0o022 != 0) {
			proposed := mode &^ 0o022
			if f.Kind == "sudoers" || f.Kind == "authorized_keys" {
				proposed = mode & 0o600
				if proposed == 0 {
					proposed = 0o600
				}
			}
			act := Action{
				ID:                   "REM-FILE-" + domain.Hash(f.Path)[:8],
				ControlID:            "LASA-FS-003",
				Domain:               "filesystem",
				Title:                fmt.Sprintf("Tighten permissions on sensitive file %s (%04o -> %04o)", f.Path, mode, proposed),
				TargetResource:       f.Path,
				ResourceType:         "file",
				Operation:            OpChmodFile,
				Executable:           true,
				RecommendationOnly:   false,
				RiskTier:             "low",
				CurrentState:         fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
				ProposedState:        fmt.Sprintf("mode=%04o", proposed),
				ExpectedInode:        f.Inode,
				ExpectedDevice:       f.Device,
				ExpectedBeforeMode:   mode,
				ProposedMode:         proposed,
				Preconditions:        []string{"inode and device match snapshot", "target is a regular file (O_NOFOLLOW)", "current mode matches snapshot"},
				RequiredPrivilege:    "root or file owner",
				Platform:             "linux",
				Reversible:           true,
				RestartRequired:      false,
				BlastRadius:          "low",
				VerificationEvidence: []string{"file.metadata:" + f.Path},
				RemediationGuidance:  fmt.Sprintf("chmod %04o %s", proposed, f.Path),
				VerificationCommand:  fmt.Sprintf("stat -c '%%a %%U:%%G' %s", f.Path),
			}
			if !seenActionID[act.ID] {
				seenActionID[act.ID] = true
				act.Counterfactual = SimulateCounterfactual(snap, act)
				act.ControlsResolved = act.Counterfactual.ControlsResolved
				act.ImpactScore = computeActionScore(act, snap)
				p.Actions = append(p.Actions, act)
			}
		}
	}

	// 2. Generate typed per-control counterfactual actions for failed controls.
	for _, c := range snap.ControlResults {
		if c.Status != domain.ControlFail {
			continue
		}
		target := c.Domain + ":" + c.ID
		if len(c.Affected) > 0 {
			target = c.Affected[0]
		}
		obsKey, proposedVal, op, execAllowed, riskTier, blast, restart := classifyControlTransition(c)
		act := Action{
			ID:                   "REM-" + c.ID,
			ControlID:            c.ID,
			Domain:               c.Domain,
			Title:                fmt.Sprintf("Remediate %s: %s", c.ID, c.Title),
			TargetResource:       target,
			ResourceType:         c.Domain,
			Operation:            op,
			Executable:           execAllowed,
			RecommendationOnly:   !execAllowed,
			RiskTier:             riskTier,
			CurrentState:         c.Actual,
			ProposedState:        c.Expected,
			TargetObsKey:         obsKey,
			ProposedObsValue:     proposedVal,
			Preconditions:        []string{"verify maintenance window and host change approval"},
			RequiredPrivilege:    "root",
			Platform:             "linux",
			Reversible:           riskTier == "low",
			RestartRequired:      restart,
			BlastRadius:          blast,
			VerificationEvidence: c.Evidence,
			RemediationGuidance:  c.Remediation,
			VerificationCommand:  c.Verification,
		}
		if c.Mandatory {
			act.MandatoryResolved = 1
		}
		if !seenActionID[act.ID] {
			seenActionID[act.ID] = true
			act.Counterfactual = SimulateCounterfactual(snap, act)
			act.ControlsResolved = act.Counterfactual.ControlsResolved
			act.ImpactScore = computeActionScore(act, snap)
			p.Actions = append(p.Actions, act)
		}
	}

	// Collect finding-only remediation suggestions if no failed controls produced actions.
	if len(p.Actions) == 0 && p.TotalFindings > 0 {
		for _, f := range snap.Findings {
			if f.Suppressed {
				continue
			}
			dom := inferFindingDomain(f.RuleID)
			act := Action{
				ID:                  "REM-FIND-" + f.RuleID,
				Domain:              dom,
				Title:               fmt.Sprintf("Address finding %s: %s", f.RuleID, f.Title),
				TargetResource:      f.StableSubject,
				ResourceType:        dom,
				Operation:           OpRecommendationOnly,
				Executable:          false,
				RecommendationOnly:  true,
				RiskTier:            "medium",
				Platform:            "linux",
				BlastRadius:         "medium",
				FindingsResolved:    []string{f.RuleID},
				ImpactScore:         sevWeight(f.Severity),
				RemediationGuidance: f.Remediation,
			}
			if !seenActionID[act.ID] {
				seenActionID[act.ID] = true
				p.Actions = append(p.Actions, act)
			}
		}
	}

	sort.Slice(p.Actions, func(i, j int) bool {
		if p.Actions[i].ImpactScore != p.Actions[j].ImpactScore {
			return p.Actions[i].ImpactScore > p.Actions[j].ImpactScore
		}
		return p.Actions[i].ID < p.Actions[j].ID
	})
	if digest, err := p.ComputeDigest(); err == nil {
		p.PlanDigest = digest
	}
	return p
}

// SimulateCounterfactual clones snap, applies action's hypothetical state
// transition to the clone, rebuilds the security trust graph, re-evaluates all
// security controls, and reports exact modeled before/after outcomes.
// NEVER modifies snap or host state.
func SimulateCounterfactual(snap *domain.Snapshot, action Action) *CounterfactualResult {
	res := &CounterfactualResult{Outcome: OutcomeUnknownImpact}
	if snap == nil {
		res.Summary = "snapshot unavailable for counterfactual simulation"
		return res
	}
	baseline := "general"
	if snap.Assessment != nil && snap.Assessment.Baseline != "" {
		baseline = snap.Assessment.Baseline
	}

	beforeCtrls, _, _ := assessment.Evaluate(snap, assessment.Options{Baseline: baseline})
	beforeStatus := map[string]domain.ControlStatus{}
	for _, c := range beforeCtrls {
		beforeStatus[c.ID] = c.Status
		switch c.Status {
		case domain.ControlFail:
			res.ControlsBeforeFail++
		case domain.ControlPass:
			res.ControlsBeforePass++
		}
	}
	beforeWriteEdges := countWriteEdges(snap.Graph)

	// Deep-clone evidence snapshot so original snapshot is strictly untouched.
	cloned := cloneSnapshot(snap)
	transitionApplied := applyHypotheticalTransition(&cloned, action)
	if !transitionApplied {
		res.Outcome = OutcomeUnknownImpact
		res.ControlsAfterFail = res.ControlsBeforeFail
		res.ControlsAfterPass = res.ControlsBeforePass
		res.Summary = "no typed state transition could be modeled for this action; manual impact review required"
		return res
	}

	// Rebuild trust graph over mutated clone to recompute authz canWrite edges!
	if _, err := graph.Build(&cloned); err == nil {
		afterWriteEdges := countWriteEdges(cloned.Graph)
		res.AuthzWriteEdgesDelta = afterWriteEdges - beforeWriteEdges
	}

	afterCtrls, _, _ := assessment.Evaluate(&cloned, assessment.Options{Baseline: baseline})
	for _, c := range afterCtrls {
		switch c.Status {
		case domain.ControlFail:
			res.ControlsAfterFail++
		case domain.ControlPass:
			res.ControlsAfterPass++
		}
		prev := beforeStatus[c.ID]
		if prev == domain.ControlFail && c.Status == domain.ControlPass {
			res.ControlsResolved = append(res.ControlsResolved, c.ID)
		} else if prev == domain.ControlPass && c.Status == domain.ControlFail {
			res.ControlsRegressed = append(res.ControlsRegressed, c.ID)
		} else if prev == domain.ControlFail && c.Status == domain.ControlFail && c.ID == action.ControlID {
			res.ControlsStillFailing = append(res.ControlsStillFailing, c.ID)
		}
	}
	sort.Strings(res.ControlsResolved)
	sort.Strings(res.ControlsRegressed)
	sort.Strings(res.ControlsStillFailing)

	switch {
	case len(res.ControlsRegressed) > 0:
		res.Outcome = OutcomePotentialRegression
		res.Summary = fmt.Sprintf("hypothetical transition resolved %d control(s) but regressed %d control(s)", len(res.ControlsResolved), len(res.ControlsRegressed))
	case len(res.ControlsResolved) > 0 && len(res.ControlsStillFailing) == 0:
		res.Outcome = OutcomePredictedImprovement
		res.Summary = fmt.Sprintf("hypothetical transition resolved %d control(s) (authz canWrite edge delta: %d)", len(res.ControlsResolved), res.AuthzWriteEdgesDelta)
	case len(res.ControlsResolved) > 0 || res.AuthzWriteEdgesDelta < 0:
		res.Outcome = OutcomePartiallyAddressed
		res.Summary = fmt.Sprintf("partially improved posture (%d control(s) resolved, authz canWrite edge delta: %d)", len(res.ControlsResolved), res.AuthzWriteEdgesDelta)
	default:
		res.Outcome = OutcomeNoImprovement
		res.Summary = "hypothetical transition produced no modeled control status change"
	}
	return res
}

// VerificationResult reports the resource-specific post-remediation check
// comparing a before-remediation snapshot against an after-remediation snapshot.
type VerificationResult struct {
	ActionID         string               `json:"action_id"`
	ControlID        string               `json:"control_id,omitempty"`
	TargetResource   string               `json:"target_resource"`
	Status           string               `json:"status"`
	BeforeStatus     domain.ControlStatus `json:"before_status,omitempty"`
	AfterStatus      domain.ControlStatus `json:"after_status,omitempty"`
	VerifiedAt       time.Time            `json:"verified_at"`
	BeforeScanID     string               `json:"before_scan_id,omitempty"`
	AfterScanID      string               `json:"after_scan_id,omitempty"`
	NewFailures      []string             `json:"new_failures,omitempty"`
	Evidence         []string             `json:"evidence,omitempty"`
	Detail           string               `json:"detail"`
}

// Verify compares before and after snapshots for a specific remediation action.
// Missing or lost visibility NEVER produces VerifyFixed!
func Verify(before, after *domain.Snapshot, action Action) VerificationResult {
	res := VerificationResult{
		ActionID:       action.ID,
		ControlID:      action.ControlID,
		TargetResource: action.TargetResource,
		VerifiedAt:     time.Now().UTC(),
	}
	if before == nil || after == nil {
		res.Status = VerifyUnknownLostVisibility
		res.Detail = "both before and after snapshots are required for remediation verification"
		return res
	}
	res.BeforeScanID = before.ScanID
	res.AfterScanID = after.ScanID

	beforeByID := map[string]domain.ControlResult{}
	for _, c := range before.ControlResults {
		beforeByID[c.ID] = c
	}
	afterByID := map[string]domain.ControlResult{}
	for _, c := range after.ControlResults {
		afterByID[c.ID] = c
	}

	// Detect any newly failing controls introduced between snapshots.
	for id, ac := range afterByID {
		if bc, ok := beforeByID[id]; ok && bc.Status == domain.ControlPass && ac.Status == domain.ControlFail {
			res.NewFailures = append(res.NewFailures, id)
		}
	}
	sort.Strings(res.NewFailures)

	if action.ControlID != "" {
		bc, hasB := beforeByID[action.ControlID]
		ac, hasA := afterByID[action.ControlID]
		if hasB {
			res.BeforeStatus = bc.Status
		}
		if hasA {
			res.AfterStatus = ac.Status
			res.Evidence = ac.Evidence
		}
		if !hasA || ac.Status == domain.ControlUnknown || ac.Status == domain.ControlError || ac.Status == domain.ControlNotAssessed {
			res.Status = VerifyUnknownLostVisibility
			res.Detail = fmt.Sprintf("control %s is %s in post-remediation scan; missing evidence cannot verify fix", action.ControlID, ac.Status)
			return res
		}
		if ac.Status == domain.ControlPass {
			if len(res.NewFailures) > 0 {
				res.Status = VerifyNewIssueIntroduced
				res.Detail = fmt.Sprintf("control %s passed, but %d new failure(s) appeared (%s)", action.ControlID, len(res.NewFailures), strings.Join(res.NewFailures, ", "))
				return res
			}
			res.Status = VerifyFixed
			res.Detail = fmt.Sprintf("control %s transitioned %s -> PASS with observed evidence", action.ControlID, bc.Status)
			return res
		}
		if bc.Status == domain.ControlPass && ac.Status == domain.ControlFail {
			res.Status = VerifyRegressed
			res.Detail = fmt.Sprintf("control %s regressed PASS -> FAIL (%s)", action.ControlID, ac.Reason)
			return res
		}
		if len(ac.Affected) < len(bc.Affected) && len(ac.Affected) > 0 {
			res.Status = VerifyPartiallyFixed
			res.Detail = fmt.Sprintf("control %s still failing, affected resources reduced from %d to %d", action.ControlID, len(bc.Affected), len(ac.Affected))
			return res
		}
		res.Status = VerifyStillFailing
		res.Detail = fmt.Sprintf("control %s remains FAIL (%s)", action.ControlID, ac.Reason)
		return res
	}

	res.Status = VerifyUnknownLostVisibility
	res.Detail = "action has no target control identity to verify"
	return res
}

func applyHypotheticalTransition(snap *domain.Snapshot, act Action) bool {
	applied := false
	if act.Operation == OpChmodFile || act.Operation == OpChmodDir {
		for i := range snap.Files {
			if snap.Files[i].Path == act.TargetResource {
				// Preserve file type bits (S_IFMT) and replace permission bits.
				snap.Files[i].Mode = (snap.Files[i].Mode &^ 0o7777) | (act.ProposedMode & 0o7777)
				applied = true
			}
		}
		if act.ControlID == "LASA-FS-003" {
			updateObs(snap, "fs.writable_sensitive_count", "0")
			applied = true
		}
	}
	if act.TargetObsKey != "" && act.ProposedObsValue != "" {
		updateObs(snap, act.TargetObsKey, act.ProposedObsValue)
		applied = true
	}
	return applied
}

func updateObs(snap *domain.Snapshot, key, val string) {
	found := false
	for i := range snap.Observations {
		if snap.Observations[i].Key == key {
			snap.Observations[i].Value = val
			snap.Observations[i].State = domain.Observed
			found = true
		}
	}
	if !found {
		snap.Observations = append(snap.Observations, domain.Fact(snap.Host.ID, key, val, "counterfactual-sim", "remediation", domain.Observed, snap.Completed))
	}
}

func cloneSnapshot(s *domain.Snapshot) domain.Snapshot {
	c := *s
	c.Processes = slices.Clone(s.Processes)
	c.Sockets = slices.Clone(s.Sockets)
	c.Interfaces = slices.Clone(s.Interfaces)
	c.Mounts = slices.Clone(s.Mounts)
	c.Files = slices.Clone(s.Files)
	c.Services = slices.Clone(s.Services)
	c.Containers = slices.Clone(s.Containers)
	c.Controls = slices.Clone(s.Controls)
	c.Packages = slices.Clone(s.Packages)
	c.Observations = slices.Clone(s.Observations)
	c.Vulnerabilities = slices.Clone(s.Vulnerabilities)
	c.ControlResults = nil
	c.Findings = nil
	c.Graph = domain.Graph{}
	return c
}

func countWriteEdges(g domain.Graph) int {
	n := 0
	for _, e := range g.Edges {
		if e.Type == graph.EdgeCanWrite {
			n++
		}
	}
	return n
}

// classifyControlTransition maps a failed control to its hypothetical
// observation key/value and enforces the strict risk boundary keeping high-risk
// operations (SSH, firewall, PAM, sudo, services, packages, boot, storage, MAC)
// recommendation-only.
func classifyControlTransition(c domain.ControlResult) (obsKey, proposedVal, op string, executable bool, riskTier, blast string, restart bool) {
	op = OpRecommendationOnly
	executable = false
	riskTier = "medium"
	blast = "medium"

	// High-risk domains ALWAYS remain recommendation-only (Section 50).
	switch c.Domain {
	case "ssh", "network", "firewall", "auth", "sudo", "services", "packages", "boot", "storage", "mac", "wsl":
		riskTier = "high"
		blast = "high"
		if c.Domain == "boot" || c.Domain == "storage" || c.Domain == "wsl" {
			restart = true
		}
	case "kernel":
		// Low-risk reversible sysctls may be modeled cleanly.
		if strings.HasPrefix(c.Expected, "kernel.") || strings.HasPrefix(c.Expected, "net.") || strings.HasPrefix(c.Expected, "fs.") {
			parts := strings.Fields(c.Expected)
			if len(parts) >= 3 && (parts[1] == "=" || parts[1] == ">=") {
				obsKey = parts[0]
				proposedVal = parts[2]
				riskTier = "low"
				blast = "low"
			}
		}
		return obsKey, proposedVal, op, executable, riskTier, blast, restart
	default:
		riskTier = "medium"
		blast = "low"
	}

	// Parse canonical "key = value" expectations for counterfactual simulation (never auto-executed!).
	parts := strings.Fields(c.Expected)
	if len(parts) >= 3 && (parts[1] == "=" || parts[1] == ">=" || parts[1] == "<=") {
		if strings.Contains(parts[0], ".") {
			obsKey = parts[0]
			proposedVal = strings.TrimRight(parts[2], ",")
		}
	}
	return obsKey, proposedVal, op, executable, riskTier, blast, restart
}

func computeActionScore(act Action, snap *domain.Snapshot) int {
	score := 15
	if snap != nil {
		for _, c := range snap.ControlResults {
			if c.ID == act.ControlID {
				score = sevWeight(c.Severity)
				if c.Mandatory {
					score += 25
				}
				break
			}
		}
	}
	if act.Counterfactual != nil {
		score += len(act.Counterfactual.ControlsResolved) * 20
		if act.Counterfactual.AuthzWriteEdgesDelta < 0 {
			score += (-act.Counterfactual.AuthzWriteEdgesDelta) * 10
		}
		if len(act.Counterfactual.ControlsRegressed) > 0 {
			score -= 50
		}
	}
	if act.Reversible && !act.RestartRequired {
		score += 5
	}
	if score < 0 {
		score = 0
	}
	return score
}

func inferFindingDomain(ruleID string) string {
	u := strings.ToUpper(ruleID)
	switch {
	case strings.Contains(u, "-SSH-"):
		return "ssh"
	case strings.Contains(u, "-KRN-"):
		return "kernel"
	case strings.Contains(u, "-NET-"), strings.Contains(u, "FIREWALL"):
		return "firewall"
	case strings.Contains(u, "-PKG-"):
		return "packages"
	case strings.Contains(u, "-SVC-"):
		return "services"
	case strings.Contains(u, "-WKL-"), strings.Contains(u, "-TLS-"):
		return "workloads"
	case strings.Contains(u, "-CRED-"):
		return "credentials"
	case strings.Contains(u, "-XDOM-"):
		return "cross-domain"
	default:
		return "host"
	}
}

func sevWeight(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 100
	case "high":
		return 70
	case "medium":
		return 40
	case "low":
		return 15
	default:
		return 5
	}
}

// ParseModeOctal parses an octal permission string like "0600" or "755".
func ParseModeOctal(raw string) (uint32, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 8, 32)
	if err != nil || v > 0o7777 {
		return 0, fmt.Errorf("invalid octal mode %q", raw)
	}
	return uint32(v), nil
}
