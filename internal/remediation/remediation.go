// Package remediation implements LASA's genuine counterfactual remediation
// simulation engine, resource-specific verification classifier, and strictly
// separated, explicitly authorized low-risk controlled remediation lifecycle.
//
// SECURITY INVARIANT: Simulate, BuildPlan, and Verify NEVER modify host files,
// firewall rules, services, or packages. Only the explicitly invoked, locally
// host-bound, digest-approved Executor performs allowlisted reversible operations.
package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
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

// Remediation verification classifications.
const (
	VerifyFixed                 = "verified_fixed"
	VerifyPartiallyFixed        = "partially_fixed"
	VerifyStillFailing          = "still_failing"
	VerifyUnknownLostVisibility = "unknown_lost_visibility"
	VerifyRegressed             = "regressed"
	VerifyNewIssueIntroduced    = "new_issue_introduced"
	VerifyAlreadyPassing        = "already_passing"
	VerifyIncomparable          = "incomparable_scope"
	VerifyResourceReplaced      = "resource_replaced"
	VerifyPostureImproved       = "posture_improved_different_state"
	VerifyExactPostcondition    = "exact_planned_postcondition_verified"
	VerifyAuthenticated         = "authenticated_execution_verified"
)

// Distinct verification assurance modes separating historical comparisons,
// resource-specific comparisons, strict plan verification, local journal
// correlation, authenticated provenance, post-reboot reassessment, and legacy
// limited-assurance reports.
const (
	ModeHistoricalControlComparison = "historical_control_comparison"
	ModeResourcePostureComparison   = "resource_posture_comparison"
	ModePlannedOperation            = "planned_operation"
	ModeExactPlannedPostcondition   = "exact_planned_postcondition_verified"
	ModeJournalCorrelated           = "journal_correlated_verification"
	ModeAuthenticatedProvenance     = "authenticated_execution_provenance"
	ModePostRebootReassessment      = "post_reboot_reassessment"
	ModeLegacyLimitedAssurance      = "legacy_limited_assurance_comparison"
)

// Explicit execution provenance classifications.
// Note: ProvenanceLocalJournal correlates an unkeyed SHA-256 PlanDigest against
// a locally written ExecutionJournal; it is tamper-evident local correlation,
// NOT independent cryptographic publisher authentication.
// ProvenanceAuthenticated additionally requires a valid Ed25519 signature
// verified against an independently trusted public key.
const (
	ProvenanceUnprovenSnapshot = "unproven_snapshot_comparison"
	ProvenanceLocalJournal     = "local_execution_journal_correlated"
	ProvenanceAuthenticated    = "authenticated_local_execution_provenance"
)

// Plan summarizes prioritized, resource-specific remediation actions and
// counterfactual simulation results computed from a Snapshot.
type Plan struct {
	Schema                   string    `json:"schema"`
	HostID                   string    `json:"host_id"`
	BootID                   string    `json:"boot_id,omitempty"`
	Platform                 string    `json:"platform,omitempty"`
	MountNamespace           string    `json:"mount_namespace,omitempty"`
	UserNamespace            string    `json:"user_namespace,omitempty"`
	PIDNamespace             string    `json:"pid_namespace,omitempty"`
	Profile                  string    `json:"profile,omitempty"`
	CollectionScope          string    `json:"collection_scope,omitempty"`
	OfflineRoot              string    `json:"offline_root,omitempty"`
	Baseline                 string    `json:"baseline,omitempty"`
	PolicyFingerprint        string    `json:"policy_fingerprint,omitempty"`
	PolicyFingerprintVersion string    `json:"policy_fingerprint_version,omitempty"`
	PolicyEquivalent         bool      `json:"policy_equivalent"`
	SnapshotScanID           string    `json:"snapshot_scan_id,omitempty"`
	SnapshotEvidenceDigest   string    `json:"snapshot_evidence_digest,omitempty"`
	SnapshotCompletedAt      time.Time `json:"snapshot_completed_at,omitempty"`
	CreatedAt                time.Time `json:"created_at,omitempty"`
	ExpiresAt                time.Time `json:"expires_at,omitempty"`
	TotalFailures            int       `json:"total_failures"`
	TotalFindings            int       `json:"total_findings"`
	PlanDigest               string    `json:"plan_digest,omitempty"`
	Actions                  []Action  `json:"actions"`
}

// SimulateOptions lets callers preserve custom organizational policies during
// counterfactual re-evaluation.
type SimulateOptions struct {
	Policy *assessment.PolicyFile
	Now    func() time.Time
}

// CounterfactualResult captures the before/after delta obtained by cloning the
// evidence snapshot, applying a genuine resource-level hypothetical transition,
// rebuilding the trust graph, and re-evaluating security controls.
type CounterfactualResult struct {
	Outcome              string   `json:"outcome"`
	PolicyEquivalent     bool     `json:"policy_equivalent"`
	GraphRebuildFailed   bool     `json:"graph_rebuild_failed,omitempty"`
	ControlsBeforeFail   int      `json:"controls_before_fail"`
	ControlsAfterFail    int      `json:"controls_after_fail"`
	ControlsBeforePass   int      `json:"controls_before_pass"`
	ControlsAfterPass    int      `json:"controls_after_pass"`
	ControlsResolved     []string `json:"controls_resolved,omitempty"`
	ControlsStillFailing []string `json:"controls_still_failing,omitempty"`
	ControlsRegressed    []string `json:"controls_regressed,omitempty"`
	ControlsLostVis      []string `json:"controls_lost_visibility,omitempty"`
	RemainingInsecure    int      `json:"remaining_insecure_resources,omitempty"`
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
	TargetResourceID     string                `json:"target_resource_id,omitempty"`
	TargetNamespace      string                `json:"target_namespace,omitempty"`
	ResourceType         string                `json:"resource_type"` // file, directory, sysctl, config, service, firewall, ssh, pam, package, boot, storage, mac
	Operation            string                `json:"operation"`     // chmod_file, chmod_dir, recommendation_only
	Executable           bool                  `json:"executable"`
	RecommendationOnly   bool                  `json:"recommendation_only"`
	RiskTier             string                `json:"risk_tier"` // low, medium, high
	CurrentState         string                `json:"current_state,omitempty"`
	ProposedState        string                `json:"proposed_state,omitempty"`
	HasExpectedInode     bool                  `json:"has_expected_inode,omitempty"`
	ExpectedInode        uint64                `json:"expected_inode,omitempty"`
	HasExpectedDevice    bool                  `json:"has_expected_device,omitempty"`
	ExpectedDevice       uint64                `json:"expected_device,omitempty"`
	HasExpectedUID       bool                  `json:"has_expected_uid,omitempty"`
	ExpectedUID          uint32                `json:"expected_uid,omitempty"`
	HasExpectedGID       bool                  `json:"has_expected_gid,omitempty"`
	ExpectedGID          uint32                `json:"expected_gid,omitempty"`
	HasExpectedMode      bool                  `json:"has_expected_mode,omitempty"`
	ExpectedBeforeMode   uint32                `json:"expected_before_mode,omitempty"`
	HasExpectedFSType    bool                  `json:"has_expected_fs_type,omitempty"`
	ExpectedFSType       int64                 `json:"expected_fs_type,omitempty"`
	HasExpectedMountID   bool                  `json:"has_expected_mount_id,omitempty"`
	ExpectedMountID      uint64                `json:"expected_mount_id,omitempty"`
	ResourceCategory     string                `json:"resource_category,omitempty"` // search_dir, sensitive_file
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

// Simulate builds a typed, resource-specific remediation plan from snap.
func Simulate(snap *domain.Snapshot) Plan {
	return SimulateWithOptions(snap, SimulateOptions{})
}

// SimulateWithOptions builds a typed remediation plan while preserving an
// optional custom assessment.PolicyFile for policy-equivalent counterfactuals.
func SimulateWithOptions(snap *domain.Snapshot, opts SimulateOptions) Plan {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	p := Plan{
		Schema:           PlanSchemaVersion,
		CreatedAt:        now,
		ExpiresAt:        now.Add(24 * time.Hour),
		PolicyEquivalent: opts.Policy != nil,
	}
	if snap == nil {
		return p
	}
	p.HostID = snap.Host.ID
	p.BootID = snap.Host.BootID
	p.Platform = snap.Host.OS
	p.MountNamespace = snap.Host.MountNamespace
	p.UserNamespace = snap.Host.UserNamespace
	p.PIDNamespace = snap.Host.PIDNamespace
	p.Profile = snap.Profile
	p.CollectionScope = snap.Host.Scope
	p.SnapshotScanID = snap.ScanID
	p.SnapshotCompletedAt = snap.Completed
	if dig, derr := ComputeSnapshotEvidenceDigest(snap); derr == nil {
		p.SnapshotEvidenceDigest = dig
	}
	if strings.HasPrefix(snap.Host.Scope, "Offline rootfs scan") {
		p.OfflineRoot = snap.Host.Scope
	}
	if snap.Assessment != nil {
		p.Baseline = snap.Assessment.Baseline
		p.PolicyFingerprint = snap.Assessment.PolicyFingerprint
		p.PolicyFingerprintVersion = snap.Assessment.PolicyFingerprintVersion
		if opts.Policy == nil && isBuiltinBaseline(snap.Assessment.Baseline) {
			p.PolicyEquivalent = true
		}
	}
	// If host mount namespace was not recorded directly on Host, only adopt it
	// when observed processes report a single uniform non-empty mount namespace.
	if p.MountNamespace == "" {
		uniformMnt := ""
		conflict := false
		for _, pr := range snap.Processes {
			if mns := pr.Namespaces["mnt"]; mns != "" {
				if uniformMnt == "" {
					uniformMnt = mns
				} else if uniformMnt != mns {
					conflict = true
					break
				}
			}
		}
		if !conflict {
			p.MountNamespace = uniformMnt
		}
	}
	metaObserved := map[string]bool{}
	for _, o := range snap.Observations {
		if o.Key == "file.metadata" && o.State == domain.Observed && o.Subject != "" {
			metaObserved[o.Subject] = true
		}
	}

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

	seenActionID := map[string]bool{}
	defaultPol := TrustedOperationPolicy{AllowedRoot: "/"}

	// 1. Generate resource-specific file/directory permission actions from actual Files.
	// High-risk paths (sudoers, PAM, SSH, shadow, etc.) stay strictly recommendation_only!
	for _, f := range snap.Files {
		mode := f.Mode & 0o7777
		isDir := f.Kind == "directory" || (f.Mode&0o170000 == 0o040000)
		isSensitive := f.Kind == "sudoers" || f.Kind == "service_config" || f.Kind == "authorized_keys" || f.Kind == "cron" || f.Kind == "pam" || f.Kind == "runtime_socket"
		isSearchDir := f.Path == "/usr/bin" || f.Path == "/usr/sbin" || f.Path == "/usr/local/bin" || f.Path == "/usr/local/sbin"
		if isDir && isSearchDir && (mode&0o022 != 0) {
			proposed := mode &^ 0o022
			hasMeta := metaObserved[f.ID]
			act := Action{
				ID:                   "REM-DIR-" + domain.Hash(f.Path, f.MountNamespace)[:8],
				ControlID:            "LASA-FS-004",
				Domain:               "filesystem",
				Title:                fmt.Sprintf("Remove group/world write bits on search directory %s (%04o -> %04o)", f.Path, mode, proposed),
				TargetResource:       f.Path,
				TargetResourceID:     domain.Hash(snap.Host.ID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), f.Path),
				TargetNamespace:      f.MountNamespace,
				ResourceType:         "directory",
				Operation:            OpChmodDir,
				RiskTier:             "low",
				CurrentState:         fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
				ProposedState:        fmt.Sprintf("mode=%04o", proposed),
				HasExpectedInode:     f.Inode != 0,
				ExpectedInode:        f.Inode,
				HasExpectedDevice:    f.Device != 0,
				ExpectedDevice:       f.Device,
				HasExpectedUID:       hasMeta,
				ExpectedUID:          f.UID,
				HasExpectedGID:       hasMeta,
				ExpectedGID:          f.GID,
				HasExpectedMode:      hasMeta && mode != 0,
				ExpectedBeforeMode:   mode,
				HasExpectedFSType:    f.FSType != 0,
				ExpectedFSType:       f.FSType,
				HasExpectedMountID:   f.MountID != 0,
				ExpectedMountID:      f.MountID,
				ResourceCategory:     "search_dir",
				ProposedMode:         proposed,
				Preconditions:        []string{"inode, device, mount_id, and fs_type match snapshot", "openat2 no-symlink full path", "no extended POSIX ACLs or file caps", "current mode and owner match snapshot"},
				RequiredPrivilege:    "root or directory owner",
				Platform:             "linux",
				Reversible:           true,
				BlastRadius:          "low",
				VerificationEvidence: []string{"file.metadata:" + f.Path},
				RemediationGuidance:  fmt.Sprintf("chmod %04o %s", proposed, f.Path),
				VerificationCommand:  fmt.Sprintf("stat -c '%%a %%U:%%G' %s", f.Path),
			}
			// Require complete host/boot/mnt/user/pid namespace + device/inode/owner/mode/fs_type/mount_id binding before marking executable.
			if p.HostID != "" && p.BootID != "" && p.MountNamespace != "" && p.UserNamespace != "" && p.PIDNamespace != "" &&
				f.MountNamespace != "" && f.MountNamespace == p.MountNamespace &&
				act.HasExpectedInode && act.HasExpectedDevice && act.HasExpectedUID && act.HasExpectedGID &&
				act.HasExpectedMode && act.HasExpectedFSType && act.HasExpectedMountID &&
				f.ACL == domain.NotObserved && f.Capabilities == "" && ValidateTargetPathPolicy(defaultPol, act) == nil {
				act.Executable = true
				act.RecommendationOnly = false
			} else {
				act.Executable = false
				act.RecommendationOnly = true
				act.Operation = OpRecommendationOnly
			}
			if !seenActionID[act.ID] {
				seenActionID[act.ID] = true
				act.Counterfactual = SimulateCounterfactualWithOptions(snap, act, opts)
				act.ControlsResolved = act.Counterfactual.ControlsResolved
				act.ImpactScore = computeActionScore(act, snap)
				p.Actions = append(p.Actions, act)
			}
		} else if !isDir && isSensitive && (mode&0o022 != 0) {
			// Only remove excessive group/other write bits without stripping group read bits.
			proposed := mode &^ 0o022
			hasMeta := metaObserved[f.ID]
			act := Action{
				ID:                   "REM-FILE-" + domain.Hash(f.Path, f.MountNamespace)[:8],
				ControlID:            "LASA-FS-002",
				Domain:               "filesystem",
				Title:                fmt.Sprintf("Remove group/world write bits on sensitive file %s (%04o -> %04o)", f.Path, mode, proposed),
				TargetResource:       f.Path,
				TargetResourceID:     domain.Hash(snap.Host.ID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), f.Path),
				TargetNamespace:      f.MountNamespace,
				ResourceType:         "file",
				Operation:            OpChmodFile,
				RiskTier:             "low",
				CurrentState:         fmt.Sprintf("mode=%04o uid=%d gid=%d", mode, f.UID, f.GID),
				ProposedState:        fmt.Sprintf("mode=%04o", proposed),
				HasExpectedInode:     f.Inode != 0,
				ExpectedInode:        f.Inode,
				HasExpectedDevice:    f.Device != 0,
				ExpectedDevice:       f.Device,
				HasExpectedUID:       hasMeta,
				ExpectedUID:          f.UID,
				HasExpectedGID:       hasMeta,
				ExpectedGID:          f.GID,
				HasExpectedMode:      hasMeta && mode != 0,
				ExpectedBeforeMode:   mode,
				HasExpectedFSType:    f.FSType != 0,
				ExpectedFSType:       f.FSType,
				HasExpectedMountID:   f.MountID != 0,
				ExpectedMountID:      f.MountID,
				ResourceCategory:     "sensitive_file",
				ProposedMode:         proposed,
				Preconditions:        []string{"inode, device, mount_id, and fs_type match snapshot", "openat2 no-symlink full path", "no extended POSIX ACLs or file caps", "current mode and owner match snapshot"},
				RequiredPrivilege:    "root or file owner",
				Platform:             "linux",
				Reversible:           true,
				BlastRadius:          "low",
				VerificationEvidence: []string{"file.metadata:" + f.Path},
				RemediationGuidance:  fmt.Sprintf("chmod %04o %s", proposed, f.Path),
				VerificationCommand:  fmt.Sprintf("stat -c '%%a %%U:%%G' %s", f.Path),
			}
			// Sensitive system auth/sudo/ssh/pam files are ALWAYS denied by TrustedOperationPolicy -> recommendation_only!
			if p.HostID != "" && p.BootID != "" && p.MountNamespace != "" && p.UserNamespace != "" && p.PIDNamespace != "" &&
				f.MountNamespace != "" && f.MountNamespace == p.MountNamespace &&
				act.HasExpectedInode && act.HasExpectedDevice && act.HasExpectedUID && act.HasExpectedGID &&
				act.HasExpectedMode && act.HasExpectedFSType && act.HasExpectedMountID &&
				f.ACL == domain.NotObserved && f.Capabilities == "" && ValidateTargetPathPolicy(defaultPol, act) == nil {
				act.Executable = true
				act.RecommendationOnly = false
			} else {
				act.Executable = false
				act.RecommendationOnly = true
				act.Operation = OpRecommendationOnly
				act.RiskTier = "high"
			}
			if !seenActionID[act.ID] {
				seenActionID[act.ID] = true
				act.Counterfactual = SimulateCounterfactualWithOptions(snap, act, opts)
				act.ControlsResolved = act.Counterfactual.ControlsResolved
				act.ImpactScore = computeActionScore(act, snap)
				p.Actions = append(p.Actions, act)
			}
		}
	}

	// 2. Generate typed per-control actions for failed controls.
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
			act.Counterfactual = SimulateCounterfactualWithOptions(snap, act, opts)
			act.ControlsResolved = act.Counterfactual.ControlsResolved
			act.ImpactScore = computeActionScore(act, snap)
			p.Actions = append(p.Actions, act)
		}
	}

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

// SimulateCounterfactual runs genuine counterfactual evaluation on a cloned
// snapshot without mutating snap or the host.
func SimulateCounterfactual(snap *domain.Snapshot, action Action) *CounterfactualResult {
	return SimulateCounterfactualWithOptions(snap, action, SimulateOptions{})
}

// SimulateCounterfactualWithOptions preserves optional custom policy semantics
// during counterfactual re-evaluation and explicitly reports non-modelable
// actions as OutcomeUnknownImpact (never synthesizing fake aggregate fixes).
func SimulateCounterfactualWithOptions(snap *domain.Snapshot, action Action, opts SimulateOptions) *CounterfactualResult {
	res := &CounterfactualResult{Outcome: OutcomeUnknownImpact}
	if snap == nil {
		res.Summary = "snapshot unavailable for counterfactual simulation"
		return res
	}
	baseline := "general"
	if snap.Assessment != nil && snap.Assessment.Baseline != "" {
		baseline = snap.Assessment.Baseline
	}
	res.PolicyEquivalent = opts.Policy != nil || isBuiltinBaseline(baseline)

	evalOpts := assessment.Options{Baseline: baseline, Policy: opts.Policy}
	beforeCtrls, _, _ := assessment.Evaluate(snap, evalOpts)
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

	cloned := cloneSnapshot(snap)
	transitionApplied, remainingInsecure := applyResourceTransition(&cloned, action)
	res.RemainingInsecure = remainingInsecure
	if !transitionApplied {
		res.Outcome = OutcomeUnknownImpact
		res.ControlsAfterFail = res.ControlsBeforeFail
		res.ControlsAfterPass = res.ControlsBeforePass
		res.Summary = "no concrete resource-level state transition can be modeled from available evidence; impact is unknown"
		return res
	}

	// Rebuild trust graph over mutated clone; explicitly surface any rebuild error!
	if _, err := graph.Build(&cloned); err != nil {
		res.GraphRebuildFailed = true
		res.Outcome = OutcomeUnknownImpact
		res.Summary = fmt.Sprintf("counterfactual trust graph rebuild failed: %v", err)
		return res
	}
	afterWriteEdges := countWriteEdges(cloned.Graph)
	res.AuthzWriteEdgesDelta = afterWriteEdges - beforeWriteEdges

	afterCtrls, _, _ := assessment.Evaluate(&cloned, evalOpts)
	for _, c := range afterCtrls {
		switch c.Status {
		case domain.ControlFail:
			res.ControlsAfterFail++
		case domain.ControlPass:
			res.ControlsAfterPass++
		}
		prev := beforeStatus[c.ID]
		switch {
		case prev == domain.ControlFail && c.Status == domain.ControlPass:
			res.ControlsResolved = append(res.ControlsResolved, c.ID)
		case prev == domain.ControlPass && c.Status == domain.ControlFail:
			res.ControlsRegressed = append(res.ControlsRegressed, c.ID)
		case (prev == domain.ControlPass || prev == domain.ControlFail) && (c.Status == domain.ControlUnknown || c.Status == domain.ControlError):
			res.ControlsLostVis = append(res.ControlsLostVis, c.ID)
		case prev == domain.ControlFail && c.Status == domain.ControlFail && c.ID == action.ControlID:
			res.ControlsStillFailing = append(res.ControlsStillFailing, c.ID)
		}
	}
	sort.Strings(res.ControlsResolved)
	sort.Strings(res.ControlsRegressed)
	sort.Strings(res.ControlsStillFailing)
	sort.Strings(res.ControlsLostVis)

	switch {
	case len(res.ControlsRegressed) > 0:
		res.Outcome = OutcomePotentialRegression
		res.Summary = fmt.Sprintf("hypothetical transition resolved %d control(s) but regressed %d control(s)", len(res.ControlsResolved), len(res.ControlsRegressed))
	case len(res.ControlsResolved) > 0 && len(res.ControlsStillFailing) == 0 && remainingInsecure == 0:
		res.Outcome = OutcomePredictedImprovement
		res.Summary = fmt.Sprintf("hypothetical transition resolved %d control(s) (authz canWrite edge delta: %d)", len(res.ControlsResolved), res.AuthzWriteEdgesDelta)
	case len(res.ControlsResolved) > 0 || res.AuthzWriteEdgesDelta < 0 || remainingInsecure > 0:
		res.Outcome = OutcomePartiallyAddressed
		res.Summary = fmt.Sprintf("partially improved posture (%d control(s) resolved, %d insecure peer resource(s) remain, authz canWrite delta: %d)", len(res.ControlsResolved), remainingInsecure, res.AuthzWriteEdgesDelta)
	default:
		res.Outcome = OutcomeNoImprovement
		res.Summary = "hypothetical transition produced no modeled control status change"
	}
	return res
}

// VerifyOptions configures strict plan-based verification and optional
// read-only local execution-journal correlation and authenticated provenance.
type VerifyOptions struct {
	ActionFilter                 string
	JournalPath                  string
	AttemptID                    string // optional explicit execution attempt selection
	RequireAuthenticated         bool
	RequireEndToEndAuthenticated bool
	TrustedKeyPath               string // optional single trusted public key JSON
	TrustStoreDir                string // optional trust-store directory
	// RecoveryDir is the independently configured trusted 0700 recovery
	// directory used for strict recovery-artifact verification. Absolute
	// paths from imported journals are never used to select recovery storage.
	RecoveryDir  string
	MinAssurance string // planned_operation | exact_postcondition | journal_correlated | authenticated | end_to_end_authenticated
	Now          func() time.Time
}

// VerificationResult reports host-bound, chronologically validated,
// resource-specific post-remediation posture verification between two snapshots.
// Snapshot comparison verifies observed posture transitions; it does NOT prove
// that LASA executed the change unless correlated against a trusted local
// execution journal (and even then, an unkeyed SHA-256 digest provides local
// integrity correlation rather than independent cryptographic authentication).
type VerificationResult struct {
	ActionID                string               `json:"action_id"`
	VerificationMode        string               `json:"verification_mode,omitempty"`
	ExecutionProvenance     string               `json:"execution_provenance,omitempty"`
	PlanDigest              string               `json:"plan_digest,omitempty"`
	SnapshotEvidenceDigest  string               `json:"snapshot_evidence_digest,omitempty"`
	ControlID               string               `json:"control_id,omitempty"`
	TargetResource          string               `json:"target_resource"`
	TargetResourceID        string               `json:"target_resource_id,omitempty"`
	HostID                  string               `json:"host_id,omitempty"`
	Status                  string               `json:"status"`
	BeforeStatus            domain.ControlStatus `json:"before_status,omitempty"`
	AfterStatus             domain.ControlStatus `json:"after_status,omitempty"`
	ResourceIdentityStatus  string               `json:"resource_identity_status,omitempty"`
	BeforeResourceState     string               `json:"before_resource_state,omitempty"`
	ExpectedAfterState      string               `json:"expected_after_state,omitempty"`
	ActualAfterState        string               `json:"actual_after_state,omitempty"`
	PostconditionStatus     string               `json:"postcondition_status,omitempty"`
	ExactPostconditionMatch bool                 `json:"exact_postcondition_match,omitempty"`
	SecurityPostureImproved bool                 `json:"security_posture_improved,omitempty"`
	UnintendedChanges       []string             `json:"unintended_changes,omitempty"`
	VerifiedAt              time.Time            `json:"verified_at"`
	BeforeScanID            string               `json:"before_scan_id,omitempty"`
	AfterScanID             string               `json:"after_scan_id,omitempty"`
	JournalPath             string               `json:"journal_path,omitempty"`
	JournalState            string               `json:"journal_state,omitempty"`
	JournalTimestamp        time.Time            `json:"journal_timestamp,omitempty"`
	ExecutionAttemptID      string               `json:"execution_attempt_id,omitempty"`
	SignatureStatus         string               `json:"signature_status,omitempty"`
	TrustedKeyID            string               `json:"trusted_key_id,omitempty"`
	ChronologyStatus        string               `json:"chronology_status,omitempty"`
	NewFailures             []string             `json:"new_failures,omitempty"`
	LostAssurance           []string             `json:"lost_assurance,omitempty"`
	Evidence                []string             `json:"evidence,omitempty"`
	Limitations             []string             `json:"limitations,omitempty"`
	Detail                  string               `json:"detail"`
	// Decision holds independent verification dimensions. Cryptographic
	// authentication updates SignatureTrusted / ExecutionProvenance without
	// erasing failures from other dimensions.
	Decision VerificationDecision `json:"decision,omitempty"`
}

// VerifyPlan verifies actions from an original remediation Plan (or one
// matching actionFilter when non-empty) against its originating before snapshot
// and a later after snapshot.
func VerifyPlan(before, after *domain.Snapshot, plan Plan, actionFilter string) ([]VerificationResult, error) {
	return VerifyPlanWithOptions(before, after, plan, VerifyOptions{ActionFilter: actionFilter})
}

// VerifyPlanWithOptions performs strict plan-based verification enforcing
// mandatory chronology, execution scope, canonical policy identity, complete
// resource identity, actual filesystem before/after state, exact planned
// postconditions, collector coverage, post-reboot classification, legacy
// report classification, optional journal correlation, and optional
// authenticated provenance verification.
//
// NOTE: Expired execution plans (plan.ExpiresAt in the past) remain valid for
// historical post-remediation verification.
func VerifyPlanWithOptions(before, after *domain.Snapshot, plan Plan, opts VerifyOptions) ([]VerificationResult, error) {
	if err := validateVerifyOptions(opts); err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	minAssuranceNorm := strings.ToLower(strings.TrimSpace(opts.MinAssurance))
	requireEndToEnd := opts.RequireEndToEndAuthenticated || minAssuranceNorm == "end_to_end_authenticated"
	wantAuth := opts.RequireAuthenticated || requireEndToEnd || minAssuranceNorm == "authenticated" || strings.TrimSpace(opts.TrustedKeyPath) != "" || strings.TrimSpace(opts.TrustStoreDir) != ""
	var loadedJournal *ExecutionJournal
	var journalLoadErr error
	var authVR evidence.VerifyResult
	if strings.TrimSpace(opts.JournalPath) != "" {
		j, jerr := loadExecutionJournalReadOnly(opts.JournalPath)
		if jerr != nil {
			journalLoadErr = jerr
		} else if wantAuth {
			ts, terr := buildTrustStore(opts)
			if terr != nil {
				journalLoadErr = terr
			} else if len(ts.Keys) == 0 {
				journalLoadErr = fmt.Errorf("no trusted public keys configured for authenticated verification")
				authVR.Status = evidence.SigUnknownKey
			} else {
				authJ, vr, aerr := AuthenticateJournal(j, ts)
				authVR = vr
				if aerr != nil {
					journalLoadErr = aerr
				} else {
					loadedJournal = &authJ
				}
			}
		} else {
			// Explicitly unauthenticated workflow: if an envelope is present but
			// invalid, do not silently treat unsigned outer records as verified
			// against a claimed signature — require either valid auth or no envelope.
			if j.EvidenceEnvelope != nil {
				ts, _ := buildTrustStore(opts)
				if len(ts.Keys) > 0 {
					authJ, vr, aerr := AuthenticateJournal(j, ts)
					authVR = vr
					if aerr != nil {
						journalLoadErr = fmt.Errorf("journal carries an evidence envelope that failed authentication (refusing silent unauthenticated fallback): %w", aerr)
					} else {
						loadedJournal = &authJ
						wantAuth = true // envelope authenticated; treat as authenticated provenance path
					}
				} else {
					// Envelope present without trust config: correlate unsigned body but label unauthenticated.
					loadedJournal = &j
					authVR.Status = evidence.SigUnsigned
					authVR.Detail = "journal envelope present but no trusted keys configured; correlating as unauthenticated"
				}
			} else {
				loadedJournal = &j
			}
		}
	}

	requireAuth := opts.RequireAuthenticated || requireEndToEnd || minAssuranceNorm == "authenticated"
	reqs := VerificationRequirements{
		RequireExactPostcondition:    true,
		RequireJournalCorrelation:    strings.TrimSpace(opts.JournalPath) != "" || requireAuth,
		RequireAuthenticated:         requireAuth,
		RequireEndToEndAuthenticated: requireEndToEnd,
		AllowLegacyLimited:           false,
		AllowPostReboot:              false,
		MinAssurance:                 opts.MinAssurance,
	}
	if len(plan.Actions) == 0 {
		if reqs.RequireAuthenticated || strings.TrimSpace(opts.MinAssurance) != "" || strings.TrimSpace(opts.JournalPath) != "" {
			if journalLoadErr != nil {
				return nil, fmt.Errorf("empty remediation plan cannot satisfy verification (journal error: %w)", journalLoadErr)
			}
			return nil, fmt.Errorf("remediation plan contains no actions to verify")
		}
		return []VerificationResult{}, nil
	}

	// Hoist expensive snapshot digest, trust store, manifest, lifecycle, and
	// checkpoint checks ONCE outside the per-action loop (prevents O(N*M) DoS).
	var cachedTrust evidence.TrustStore
	var cachedTrustErr error
	hasTrustQuery := strings.TrimSpace(opts.TrustStoreDir) != "" || strings.TrimSpace(opts.TrustedKeyPath) != ""
	if hasTrustQuery || reqs.RequireAuthenticated ||
		(before != nil && before.EvidenceManifest != nil && len(before.EvidenceManifest.EvidenceEnvelope) > 0) ||
		(after != nil && after.EvidenceManifest != nil && len(after.EvidenceManifest.EvidenceEnvelope) > 0) {
		cachedTrust, cachedTrustErr = buildTrustStore(opts)
	}
	var cachedBeforeDigest string
	var cachedBeforeDigestErr error
	if before != nil && plan.SnapshotEvidenceDigest != "" {
		cachedBeforeDigest, cachedBeforeDigestErr = ComputeSnapshotEvidenceDigest(before)
	}
	var cachedBeforeManifestChecked, cachedAfterManifestChecked bool
	var cachedBeforeManifestErr, cachedAfterManifestErr error
	if before != nil && before.EvidenceManifest != nil && len(before.EvidenceManifest.EvidenceEnvelope) > 0 {
		cachedBeforeManifestChecked = true
		if cachedTrustErr != nil {
			cachedBeforeManifestErr = fmt.Errorf("snapshot manifest trust material unavailable: %w", cachedTrustErr)
		} else {
			cachedBeforeManifestErr = verifySnapshotEvidenceManifest(before, plan.SnapshotEvidenceDigest, cachedTrust)
		}
	}
	if after != nil && after.EvidenceManifest != nil && len(after.EvidenceManifest.EvidenceEnvelope) > 0 {
		cachedAfterManifestChecked = true
		if cachedTrustErr != nil {
			cachedAfterManifestErr = fmt.Errorf("after snapshot manifest trust material unavailable: %w", cachedTrustErr)
		} else {
			cachedAfterManifestErr = verifySnapshotEvidenceManifest(after, "", cachedTrust)
		}
	}
	var cachedLifecycleChecked bool
	var cachedLifecycleErr error
	if loadedJournal != nil && len(loadedJournal.Events) > 0 {
		cachedLifecycleChecked = true
		lifeOpts := LifecycleValidationOptions{RequireAuthenticated: reqs.RequireAuthenticated}
		if reqs.RequireAuthenticated && cachedTrustErr == nil {
			lifeOpts.Trust = cachedTrust
			if loadedJournal.EvidenceEnvelope != nil {
				lifeOpts.ExpectedOuterKeyID = loadedJournal.EvidenceEnvelope.KeyID
			}
		}
		cachedLifecycleErr = ValidateLifecycleHistory(*loadedJournal, lifeOpts)
	}
	var cachedCheckpointErr error
	if loadedJournal != nil && strings.TrimSpace(opts.RecoveryDir) != "" {
		cachedCheckpointErr = verifyLifecycleCheckpointFreshness(opts.RecoveryDir, *loadedJournal)
	}

	var results []VerificationResult
	matched := 0
	for _, act := range plan.Actions {
		if opts.ActionFilter != "" && act.ID != opts.ActionFilter {
			continue
		}
		matched++
		res := Verify(before, after, act)
		res.VerifiedAt = now
		res.VerificationMode = ModePlannedOperation
		res.PlanDigest = plan.PlanDigest
		res.SnapshotEvidenceDigest = plan.SnapshotEvidenceDigest
		res.ExecutionProvenance = ProvenanceUnprovenSnapshot
		res.ChronologyStatus = "pending"
		res.Decision = emptyDecision()

		statusOverride, errMsg, postReboot, legacyPolicy, lims := validatePlanVerifyScope(before, after, plan, act, now)
		res.Limitations = append(res.Limitations, lims...)
		if statusOverride != "" {
			res.Status = statusOverride
			res.Detail = errMsg
			res.ChronologyStatus = "rejected"
			res.Decision.ScopeComparable = DimFailed
			res.Decision.ChronologyVerified = DimFailed
			if postReboot {
				res.VerificationMode = ModePostRebootReassessment
				res.Decision.ScopeComparable = DimLimited
			} else if legacyPolicy {
				res.VerificationMode = ModeLegacyLimitedAssurance
				res.Decision.PolicyComparable = DimLimited
			}
			results = append(results, finalizeVerification(res, reqs))
			continue
		}
		res.ChronologyStatus = "ok"
		res.Decision.ChronologyVerified = DimVerified
		res.Decision.ScopeComparable = DimVerified
		if legacyPolicy {
			res.Decision.PolicyComparable = DimLimited
		} else {
			res.Decision.PolicyComparable = DimVerified
		}

		// Modern strict verification requires a nonempty snapshot evidence digest.
		if plan.SnapshotEvidenceDigest == "" {
			if legacyPolicy {
				res.Decision.SnapshotBindingVerified = DimLimited
				res.Limitations = appendUnique(res.Limitations, "legacy_report_limitation: mandatory snapshot_evidence_digest missing")
			} else {
				res.Status = VerifyIncomparable
				res.Detail = "mandatory snapshot evidence digest missing from plan"
				res.Decision.SnapshotBindingVerified = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			}
		} else {
			if cachedBeforeDigestErr != nil || !strings.EqualFold(cachedBeforeDigest, plan.SnapshotEvidenceDigest) {
				res.Status = VerifyIncomparable
				res.Detail = fmt.Sprintf("before snapshot evidence digest mismatch against plan binding (plan=%s computed=%s err=%v)", shortFP(plan.SnapshotEvidenceDigest), shortFP(cachedBeforeDigest), cachedBeforeDigestErr)
				res.Decision.SnapshotBindingVerified = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			}
			res.Decision.SnapshotBindingVerified = DimVerified
		}

		// Snapshot signature verification tracks before and after manifests
		// independently. SnapshotSignatureTrusted is DimVerified ONLY when BOTH
		// before and after manifests are cryptographically verified.
		switch {
		case cachedBeforeManifestChecked && cachedBeforeManifestErr != nil:
			res.Decision.BeforeSnapshotSignatureTrusted = DimFailed
		case cachedBeforeManifestChecked:
			res.Decision.BeforeSnapshotSignatureTrusted = DimVerified
		case reqs.RequireAuthenticated || reqs.RequireEndToEndAuthenticated:
			res.Decision.BeforeSnapshotSignatureTrusted = DimUnauthenticated
		default:
			res.Decision.BeforeSnapshotSignatureTrusted = DimNotApplicable
		}
		switch {
		case cachedAfterManifestChecked && cachedAfterManifestErr != nil:
			res.Decision.AfterSnapshotSignatureTrusted = DimFailed
		case cachedAfterManifestChecked:
			res.Decision.AfterSnapshotSignatureTrusted = DimVerified
		case reqs.RequireAuthenticated || reqs.RequireEndToEndAuthenticated:
			res.Decision.AfterSnapshotSignatureTrusted = DimUnauthenticated
		default:
			res.Decision.AfterSnapshotSignatureTrusted = DimNotApplicable
		}
		switch {
		case cachedBeforeManifestChecked && cachedBeforeManifestErr != nil:
			res.Decision.SnapshotSignatureTrusted = DimFailed
			res.Status = VerifyIncomparable
			res.Detail = prependDetail("before snapshot evidence signature verification failed: "+cachedBeforeManifestErr.Error(), res.Detail)
		case cachedAfterManifestChecked && cachedAfterManifestErr != nil:
			res.Decision.SnapshotSignatureTrusted = DimFailed
			res.Status = VerifyIncomparable
			res.Detail = prependDetail("after snapshot evidence signature verification failed: "+cachedAfterManifestErr.Error(), res.Detail)
		case cachedBeforeManifestChecked && cachedAfterManifestChecked:
			res.Decision.SnapshotSignatureTrusted = DimVerified
		case cachedBeforeManifestChecked:
			res.Decision.SnapshotSignatureTrusted = DimLimited
			res.Limitations = appendUnique(res.Limitations, "trust_boundary: after snapshot carries no signed evidence manifest; snapshot authentication is partial")
		case cachedAfterManifestChecked:
			res.Decision.SnapshotSignatureTrusted = DimLimited
			res.Limitations = appendUnique(res.Limitations, "trust_boundary: before snapshot carries no signed evidence manifest; snapshot authentication is partial")
		case reqs.RequireAuthenticated || reqs.RequireEndToEndAuthenticated:
			res.Decision.SnapshotSignatureTrusted = DimUnauthenticated
			res.Limitations = appendUnique(res.Limitations, "trust_boundary: journal authentication does not authenticate otherwise unsigned snapshot contents")
		default:
			res.Decision.SnapshotSignatureTrusted = DimNotApplicable
		}

		// Actual resource-state verification is MANDATORY for filesystem-targeted actions.
		var stateCheck ResourceStateCheck
		if act.ResourceType == "file" || act.ResourceType == "directory" || act.TargetResourceID != "" {
			stateCheck = VerifyPlannedResourceState(before, after, act)
			res.ResourceIdentityStatus = stateCheck.AfterResolution.Status
			if stateCheck.BeforeResolution.Status != ResourceFound {
				res.ResourceIdentityStatus = stateCheck.BeforeResolution.Status
			}
			res.BeforeResourceState = stateCheck.BeforeState
			res.ExpectedAfterState = stateCheck.ExpectedAfterState
			res.ActualAfterState = stateCheck.ActualAfterState
			res.PostconditionStatus = stateCheck.PostconditionStatus
			res.ExactPostconditionMatch = stateCheck.ExactPostconditionMatch
			res.SecurityPostureImproved = stateCheck.SecurityPostureImproved
			res.UnintendedChanges = stateCheck.UnintendedChanges
			res.Limitations = append(res.Limitations, stateCheck.Limitations...)

			if stateCheck.BeforeStateOK {
				res.Decision.BeforeStateVerified = DimVerified
			} else {
				res.Decision.BeforeStateVerified = DimFailed
			}
			if stateCheck.BeforeResolution.Status == ResourceFound && stateCheck.AfterResolution.Status == ResourceFound {
				res.Decision.ResourceIdentityVerified = DimVerified
			} else if stateCheck.AfterResolution.Status == ResourceReplaced || stateCheck.BeforeResolution.Status == ResourceReplaced {
				res.Decision.ResourceIdentityVerified = DimFailed
			} else {
				res.Decision.ResourceIdentityVerified = DimFailed
			}
			if stateCheck.ExactPostconditionMatch {
				res.Decision.ExactPostconditionVerified = DimVerified
				res.Decision.CurrentStateEstablished = DimVerified
			} else {
				res.Decision.ExactPostconditionVerified = DimFailed
			}

			switch stateCheck.PostconditionStatus {
			case PostconditionExactMatch:
				if res.Status == VerifyFixed || res.Status == VerifyPartiallyFixed {
					res.Status = VerifyExactPostcondition
					res.VerificationMode = ModeExactPlannedPostcondition
					res.Detail = stateCheck.Detail + "; " + res.Detail
					res.Decision.SecurityAssessmentPassed = DimVerified
				} else if res.Status == VerifyStillFailing {
					res.Status = VerifyPartiallyFixed
					res.VerificationMode = ModeExactPlannedPostcondition
					res.Detail = stateCheck.Detail + "; control still fails on peer resources"
					res.Decision.SecurityAssessmentPassed = DimFailed
				} else if res.Status == VerifyAlreadyPassing {
					res.Detail = stateCheck.Detail + "; " + res.Detail
					res.Decision.SecurityAssessmentPassed = DimVerified
				} else if res.Status == VerifyNewIssueIntroduced {
					res.Decision.SecurityAssessmentPassed = DimFailed
				}
			case PostconditionImprovedDifferent, PostconditionPartial:
				res.Status = VerifyPostureImproved
				res.VerificationMode = ModePlannedOperation
				res.Detail = stateCheck.Detail + " (control compliance and exact operation correctness are distinct)"
				res.Decision.ExactPostconditionVerified = DimFailed
			case PostconditionResourceReplaced:
				res.Status = VerifyResourceReplaced
				res.Detail = stateCheck.Detail
				res.Decision.ResourceIdentityVerified = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			case PostconditionResourceMissing:
				res.Status = VerifyUnknownLostVisibility
				res.Detail = stateCheck.Detail
				res.Decision.CurrentStateEstablished = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			case PostconditionUnchanged:
				if res.Status == VerifyFixed || res.Status == VerifyPartiallyFixed {
					res.Status = VerifyIncomparable
					res.Detail = "control outcome claimed PASS but actual resource mode is unchanged from before-state: " + stateCheck.Detail
					results = append(results, finalizeVerification(res, reqs))
					continue
				}
				res.Detail = stateCheck.Detail
			case PostconditionRegressed:
				res.Status = VerifyRegressed
				res.Detail = stateCheck.Detail
				res.Decision.SecurityAssessmentPassed = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			default:
				if res.Status == VerifyFixed || res.Status == VerifyPartiallyFixed || res.Status == VerifyExactPostcondition {
					res.Status = VerifyUnknownLostVisibility
				}
				if res.Status == "" || res.Status == VerifyStillFailing {
					res.Status = VerifyUnknownLostVisibility
				}
				res.Detail = stateCheck.Detail
				if !stateCheck.BeforeStateOK {
					results = append(results, finalizeVerification(res, reqs))
					continue
				}
			}
			if res.Decision.SecurityAssessmentPassed == DimUnknown {
				switch res.Status {
				case VerifyExactPostcondition, VerifyFixed, VerifyAlreadyPassing:
					res.Decision.SecurityAssessmentPassed = DimVerified
				case VerifyNewIssueIntroduced, VerifyRegressed, VerifyStillFailing, VerifyUnknownLostVisibility:
					res.Decision.SecurityAssessmentPassed = DimFailed
				}
			}
		}

		if postReboot {
			res.VerificationMode = ModePostRebootReassessment
			res.Detail += " (post-reboot posture reassessment; does not prove original same-boot execution context or uninterrupted resource lifetime)"
			res.Limitations = append(res.Limitations, "post_reboot: device/inode equality after reboot does not prove continuity with the pre-reboot resource")
			res.Decision.CurrentStateEstablished = DimLimited
		} else if legacyPolicy {
			res.VerificationMode = ModeLegacyLimitedAssurance
			res.Detail += " (legacy limited-assurance comparison: canonical policy fingerprint unavailable)"
		}

		// Journal correlation uses the authoritative body (authenticated when required).
		if strings.TrimSpace(opts.JournalPath) != "" {
			if journalLoadErr != nil {
				res.Status = VerifyIncomparable
				res.Detail = fmt.Sprintf("execution journal correlation failed: %v", journalLoadErr)
				res.SignatureStatus = authVR.Status
				res.TrustedKeyID = authVR.KeyID
				if wantAuth || opts.RequireAuthenticated {
					res.Decision.SignatureTrusted = DimFailed
				}
				res.Decision.ExecutionCorrelated = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			}
			if loadedJournal == nil {
				res.Status = VerifyIncomparable
				res.Detail = "execution journal unavailable"
				res.Decision.ExecutionCorrelated = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			}
			if authVR.Status != "" {
				res.SignatureStatus = authVR.Status
				res.TrustedKeyID = authVR.KeyID
				if authVR.Trusted {
					res.Decision.SignatureTrusted = DimVerified
				} else if loadedJournal.EvidenceEnvelope == nil {
					res.Decision.SignatureTrusted = DimUnauthenticated
				} else {
					res.Decision.SignatureTrusted = DimFailed
				}
			}
			jRec, jErr := correlateExecutionJournalStrict(*loadedJournal, plan, act, before, after, stateCheck, opts.AttemptID)
			if jErr != nil {
				res.Status = VerifyIncomparable
				res.Detail = fmt.Sprintf("execution journal correlation mismatch: %v", jErr)
				res.Decision.ExecutionCorrelated = DimFailed
				res.Decision.ChronologyVerified = DimFailed
				results = append(results, finalizeVerification(res, reqs))
				continue
			}
			res.JournalPath = opts.JournalPath
			res.JournalState = jRec.State
			res.JournalTimestamp = jRec.Timestamp
			res.ExecutionAttemptID = jRec.AttemptID
			if res.ExecutionAttemptID == "" {
				res.ExecutionAttemptID = jRec.ExecutionID
			}
			res.Decision.ExecutionCorrelated = DimVerified
			res.Decision.ChronologyVerified = DimVerified
			if cachedLifecycleChecked {
				if cachedLifecycleErr != nil {
					res.Decision.LifecycleVerified = DimFailed
					res.Status = VerifyIncomparable
					res.Detail = prependDetail("lifecycle history invalid: "+cachedLifecycleErr.Error(), res.Detail)
				} else if cachedCheckpointErr != nil {
					res.Decision.LifecycleVerified = DimFailed
					res.Status = VerifyIncomparable
					res.Detail = prependDetail("lifecycle checkpoint freshness failed (stale/superseded journal): "+cachedCheckpointErr.Error(), res.Detail)
				} else {
					res.Decision.LifecycleVerified = DimVerified
				}
			} else if reqs.RequireAuthenticated {
				res.Decision.LifecycleVerified = DimFailed
			} else {
				res.Decision.LifecycleVerified = DimLimited
			}
			executableChmod := act.Operation == OpChmodFile || act.Operation == OpChmodDir
			if executableChmod && !act.RecommendationOnly {
				if loadedJournal == nil {
					res.Decision.RecoveryBindingVerified = DimFailed
				} else if verr := verifyRecoveryArtifactStrict(opts.RecoveryDir, plan, act, jRec, *loadedJournal); verr != nil {
					res.Decision.RecoveryBindingVerified = DimFailed
					res.Status = VerifyIncomparable
					res.Detail = prependDetail("recovery artifact verification failed: "+verr.Error(), res.Detail)
				} else {
					res.Decision.RecoveryBindingVerified = DimVerified
				}
			} else {
				res.Decision.RecoveryBindingVerified = DimNotApplicable
			}
			if res.Decision.SignatureTrusted != DimVerified {
				res.ExecutionProvenance = ProvenanceLocalJournal
				res.Limitations = appendUnique(res.Limitations, "trust_boundary: local execution journal correlation relies on an unkeyed SHA-256 plan digest inside local storage and is not independent cryptographic authentication unless RequireAuthenticated is set")
				if !postReboot && !legacyPolicy {
					res.VerificationMode = ModeJournalCorrelated
					if res.ExactPostconditionMatch {
						res.Detail = fmt.Sprintf("exact planned postcondition on %s correlated with local execution journal %s (attempt=%s state=%s at %s; local integrity correlation, not independent cryptographic authentication)", act.TargetResourceID, filepath.Base(opts.JournalPath), res.ExecutionAttemptID, jRec.State, jRec.Timestamp.UTC().Format(time.RFC3339))
					}
				}
			}
		}

		if reqs.RequireAuthenticated && res.Decision.SignatureTrusted != DimVerified {
			res.Status = VerifyIncomparable
			res.Detail = prependDetail("authenticated verification required but signature was not trusted", res.Detail)
		}

		results = append(results, finalizeVerification(res, reqs))
	}
	if opts.ActionFilter != "" && matched == 0 {
		return nil, fmt.Errorf("action %q not found in remediation plan", opts.ActionFilter)
	}
	return results, nil
}

func validateVerifyOptions(opts VerifyOptions) error {
	if opts.AttemptID != "" && strings.TrimSpace(opts.JournalPath) == "" {
		return fmt.Errorf("--attempt requires --journal")
	}
	min := strings.TrimSpace(strings.ToLower(opts.MinAssurance))
	needAuth := opts.RequireAuthenticated || opts.RequireEndToEndAuthenticated || min == "end_to_end_authenticated"
	if needAuth && strings.TrimSpace(opts.JournalPath) == "" {
		return fmt.Errorf("--require-authenticated / --require-end-to-end-authenticated requires --journal")
	}
	if needAuth && strings.TrimSpace(opts.TrustedKeyPath) == "" && strings.TrimSpace(opts.TrustStoreDir) == "" {
		return fmt.Errorf("--require-authenticated / --require-end-to-end-authenticated requires --trusted-key or --trust-store-dir")
	}
	switch min {
	case "", "planned_operation", "exact_postcondition", "exact_planned_postcondition", "journal_correlated", "authenticated", "end_to_end_authenticated":
	default:
		return fmt.Errorf("unsupported min-assurance value %q", opts.MinAssurance)
	}
	return nil
}

func validatePlanVerifyScope(before, after *domain.Snapshot, plan Plan, act Action, now time.Time) (statusOverride string, detail string, postReboot bool, legacyPolicy bool, limitations []string) {
	if before == nil || after == nil {
		return VerifyUnknownLostVisibility, "both before and after snapshots are required for remediation verification", false, false, nil
	}

	// 1. Mandatory chronology & snapshot identity checks (never skipped for zero/empty fields).
	if strings.TrimSpace(plan.SnapshotScanID) == "" {
		return VerifyIncomparable, "remediation plan missing snapshot_scan_id; cannot bind before snapshot to original plan", false, false, nil
	}
	if strings.TrimSpace(before.ScanID) == "" || before.ScanID != plan.SnapshotScanID {
		return VerifyIncomparable, fmt.Sprintf("before snapshot scan_id %q does not match plan snapshot_scan_id %q", before.ScanID, plan.SnapshotScanID), false, false, nil
	}
	if strings.TrimSpace(after.ScanID) == "" {
		return VerifyIncomparable, "after snapshot missing scan_id; cannot verify post-remediation scan identity", false, false, nil
	}
	if after.ScanID == before.ScanID {
		return VerifyIncomparable, fmt.Sprintf("after snapshot scan_id %q equals before snapshot scan_id; a distinct subsequent scan is required", after.ScanID), false, false, nil
	}
	if plan.CreatedAt.IsZero() {
		return VerifyIncomparable, "remediation plan missing created_at timestamp", false, false, nil
	}
	if plan.SnapshotCompletedAt.IsZero() {
		return VerifyIncomparable, "remediation plan missing snapshot_completed_at timestamp", false, false, nil
	}
	if before.Completed.IsZero() {
		return VerifyIncomparable, "before snapshot missing completed timestamp", false, false, nil
	}
	if after.Completed.IsZero() {
		return VerifyIncomparable, "after snapshot missing completed timestamp", false, false, nil
	}
	futureLimit := now.Add(MaxClockSkew)
	if plan.CreatedAt.After(futureLimit) || plan.SnapshotCompletedAt.After(futureLimit) || before.Completed.After(futureLimit) || after.Completed.After(futureLimit) {
		return VerifyIncomparable, "plan or snapshot timestamp is unreasonably in the future", false, false, nil
	}
	if !before.Completed.Equal(plan.SnapshotCompletedAt) {
		return VerifyIncomparable, fmt.Sprintf("before snapshot timestamp %s does not match plan snapshot_completed_at %s", before.Completed.UTC().Format(time.RFC3339), plan.SnapshotCompletedAt.UTC().Format(time.RFC3339)), false, false, nil
	}
	if plan.CreatedAt.Before(plan.SnapshotCompletedAt.Add(-MaxClockSkew)) {
		return VerifyIncomparable, "remediation plan created_at precedes its originating snapshot_completed_at", false, false, nil
	}
	if !after.Completed.After(before.Completed) {
		return VerifyIncomparable, "after snapshot timestamp must be strictly after before snapshot timestamp (reversed or identical timestamps rejected)", false, false, nil
	}
	if !after.Completed.After(plan.CreatedAt) {
		return VerifyIncomparable, "after snapshot timestamp must be strictly after remediation plan created_at", false, false, nil
	}

	// 2. Strict execution scope validation (host, platform, profile, collection scope, offline root, boot, namespaces, coverage).
	if strings.TrimSpace(plan.HostID) == "" || strings.TrimSpace(before.Host.ID) == "" || strings.TrimSpace(after.Host.ID) == "" {
		return VerifyIncomparable, "host_id binding is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if before.Host.ID != plan.HostID || after.Host.ID != plan.HostID {
		return VerifyIncomparable, fmt.Sprintf("plan host_id %q does not match before (%q) and after (%q) snapshots", plan.HostID, before.Host.ID, after.Host.ID), false, false, nil
	}
	if strings.TrimSpace(before.Host.OS) == "" || strings.TrimSpace(after.Host.OS) == "" || before.Host.OS != after.Host.OS {
		return VerifyIncomparable, fmt.Sprintf("platform OS missing or mismatched (before=%q after=%q)", before.Host.OS, after.Host.OS), false, false, nil
	}
	if plan.Platform != "" && plan.Platform != before.Host.OS {
		return VerifyIncomparable, fmt.Sprintf("plan platform %q does not match snapshot OS %q", plan.Platform, before.Host.OS), false, false, nil
	}
	if act.Platform != "" && act.Platform != before.Host.OS {
		return VerifyIncomparable, fmt.Sprintf("action %s platform %q does not match snapshot OS %q", act.ID, act.Platform, before.Host.OS), false, false, nil
	}
	if before.Platform != nil && after.Platform != nil {
		if before.Platform.Environment != "" && after.Platform.Environment != "" && before.Platform.Environment != after.Platform.Environment {
			return VerifyIncomparable, fmt.Sprintf("platform environment changed (%q -> %q)", before.Platform.Environment, after.Platform.Environment), false, false, nil
		}
		if before.Platform.DistroID != "" && after.Platform.DistroID != "" && before.Platform.DistroID != after.Platform.DistroID {
			return VerifyIncomparable, fmt.Sprintf("platform distribution changed (%q -> %q)", before.Platform.DistroID, after.Platform.DistroID), false, false, nil
		}
	}
	if strings.TrimSpace(plan.Profile) == "" || strings.TrimSpace(before.Profile) == "" || strings.TrimSpace(after.Profile) == "" {
		return VerifyIncomparable, "scan profile is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if before.Profile != plan.Profile || after.Profile != plan.Profile {
		return VerifyIncomparable, fmt.Sprintf("snapshot profile mismatch against plan profile %q (before=%q after=%q)", plan.Profile, before.Profile, after.Profile), false, false, nil
	}
	if strings.TrimSpace(before.Host.Scope) == "" || strings.TrimSpace(after.Host.Scope) == "" {
		return VerifyIncomparable, "collection scope (host.scope) is required on both before and after snapshots", false, false, nil
	}
	if before.Host.Scope != after.Host.Scope {
		return VerifyIncomparable, fmt.Sprintf("collection scope changed (%q -> %q)", before.Host.Scope, after.Host.Scope), false, false, nil
	}
	if plan.CollectionScope != "" && plan.CollectionScope != before.Host.Scope {
		return VerifyIncomparable, fmt.Sprintf("plan collection_scope %q does not match snapshot scope %q", plan.CollectionScope, before.Host.Scope), false, false, nil
	}
	if plan.OfflineRoot != "" && before.Host.Scope != plan.OfflineRoot {
		return VerifyIncomparable, fmt.Sprintf("snapshot scope %q does not match plan offline_root %q", before.Host.Scope, plan.OfflineRoot), false, false, nil
	}
	if strings.HasPrefix(before.Host.Scope, "Offline rootfs scan") && plan.OfflineRoot != before.Host.Scope {
		return VerifyIncomparable, fmt.Sprintf("offline rootfs snapshot %q requires matching plan offline_root binding", before.Host.Scope), false, false, nil
	}

	if strings.TrimSpace(plan.BootID) == "" || strings.TrimSpace(before.Host.BootID) == "" || strings.TrimSpace(after.Host.BootID) == "" {
		return VerifyIncomparable, "boot_id is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if before.Host.BootID != plan.BootID {
		return VerifyIncomparable, fmt.Sprintf("before snapshot boot_id %q does not match plan boot_id %q", before.Host.BootID, plan.BootID), false, false, nil
	}
	if after.Host.BootID != plan.BootID {
		postReboot = true
		limitations = append(limitations, fmt.Sprintf("post_reboot_reassessment: host rebooted between snapshots (before boot_id=%s, after boot_id=%s); original same-boot execution context cannot be established", plan.BootID, after.Host.BootID))
	}

	if strings.TrimSpace(plan.MountNamespace) == "" || strings.TrimSpace(before.Host.MountNamespace) == "" || strings.TrimSpace(after.Host.MountNamespace) == "" {
		return VerifyIncomparable, "mount_namespace is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if strings.TrimSpace(plan.UserNamespace) == "" || strings.TrimSpace(before.Host.UserNamespace) == "" || strings.TrimSpace(after.Host.UserNamespace) == "" {
		return VerifyIncomparable, "user_namespace is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if strings.TrimSpace(plan.PIDNamespace) == "" || strings.TrimSpace(before.Host.PIDNamespace) == "" || strings.TrimSpace(after.Host.PIDNamespace) == "" {
		return VerifyIncomparable, "pid_namespace is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if before.Host.MountNamespace != plan.MountNamespace {
		return VerifyIncomparable, fmt.Sprintf("before snapshot mount_namespace %q does not match plan mount_namespace %q", before.Host.MountNamespace, plan.MountNamespace), false, false, nil
	}
	if before.Host.UserNamespace != plan.UserNamespace {
		return VerifyIncomparable, fmt.Sprintf("before snapshot user_namespace %q does not match plan user_namespace %q", before.Host.UserNamespace, plan.UserNamespace), false, false, nil
	}
	if before.Host.PIDNamespace != plan.PIDNamespace {
		return VerifyIncomparable, fmt.Sprintf("before snapshot pid_namespace %q does not match plan pid_namespace %q", before.Host.PIDNamespace, plan.PIDNamespace), false, false, nil
	}
	if !postReboot {
		if after.Host.MountNamespace != plan.MountNamespace {
			return VerifyIncomparable, fmt.Sprintf("after snapshot mount_namespace %q does not match plan mount_namespace %q", after.Host.MountNamespace, plan.MountNamespace), false, false, nil
		}
		if after.Host.UserNamespace != plan.UserNamespace {
			return VerifyIncomparable, fmt.Sprintf("after snapshot user_namespace %q does not match plan user_namespace %q", after.Host.UserNamespace, plan.UserNamespace), false, false, nil
		}
		if after.Host.PIDNamespace != plan.PIDNamespace {
			return VerifyIncomparable, fmt.Sprintf("after snapshot pid_namespace %q does not match plan pid_namespace %q", after.Host.PIDNamespace, plan.PIDNamespace), false, false, nil
		}
	}

	// 3. Canonical policy identity validation (baseline name + versioned PolicyFingerprint).
	if strings.TrimSpace(plan.Baseline) == "" || before.Assessment == nil || strings.TrimSpace(before.Assessment.Baseline) == "" || after.Assessment == nil || strings.TrimSpace(after.Assessment.Baseline) == "" {
		return VerifyIncomparable, "baseline assessment metadata is required on plan, before snapshot, and after snapshot", false, false, nil
	}
	if before.Assessment.Baseline != plan.Baseline || after.Assessment.Baseline != plan.Baseline {
		return VerifyIncomparable, fmt.Sprintf("baseline mismatch against plan baseline %q (before=%q after=%q)", plan.Baseline, before.Assessment.Baseline, after.Assessment.Baseline), false, false, nil
	}
	fpPlan := strings.TrimSpace(plan.PolicyFingerprint)
	fpBefore := strings.TrimSpace(before.Assessment.PolicyFingerprint)
	fpAfter := strings.TrimSpace(after.Assessment.PolicyFingerprint)
	switch {
	case fpPlan != "" && fpBefore != "" && fpAfter != "":
		if fpBefore != fpPlan || fpAfter != fpPlan {
			return VerifyIncomparable, fmt.Sprintf("incompatible effective policy fingerprint despite baseline %q (plan=%s before=%s after=%s)", plan.Baseline, shortFP(fpPlan), shortFP(fpBefore), shortFP(fpAfter)), false, false, nil
		}
		if plan.PolicyFingerprintVersion != "" && before.Assessment.PolicyFingerprintVersion != "" && plan.PolicyFingerprintVersion != before.Assessment.PolicyFingerprintVersion {
			return VerifyIncomparable, fmt.Sprintf("policy fingerprint version mismatch (plan=%q before=%q)", plan.PolicyFingerprintVersion, before.Assessment.PolicyFingerprintVersion), false, false, nil
		}
		if plan.PolicyFingerprintVersion != "" && after.Assessment.PolicyFingerprintVersion != "" && plan.PolicyFingerprintVersion != after.Assessment.PolicyFingerprintVersion {
			return VerifyIncomparable, fmt.Sprintf("policy fingerprint version mismatch (plan=%q after=%q)", plan.PolicyFingerprintVersion, after.Assessment.PolicyFingerprintVersion), false, false, nil
		}
	default:
		// If any two non-empty fingerprints disagree, immediately reject as incompatible!
		if (fpPlan != "" && fpBefore != "" && fpPlan != fpBefore) ||
			(fpPlan != "" && fpAfter != "" && fpPlan != fpAfter) ||
			(fpBefore != "" && fpAfter != "" && fpBefore != fpAfter) {
			return VerifyIncomparable, fmt.Sprintf("incompatible effective policy fingerprint despite baseline %q", plan.Baseline), false, false, nil
		}
		legacyPolicy = true
		limitations = append(limitations, "legacy_report_limitation: policy_fingerprint missing on plan or snapshot; baseline name matched without canonical policy identity verification")
	}

	// 4. Complete resource identity validation (UNCONDITIONAL for resource-targeted actions).
	if act.ResourceType == "file" || act.ResourceType == "directory" || act.TargetResourceID != "" {
		if strings.TrimSpace(act.TargetResourceID) == "" {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s missing mandatory target_resource_id", act.ID), postReboot, legacyPolicy, limitations
		}
		if strings.TrimSpace(act.TargetResource) == "" || !filepath.IsAbs(act.TargetResource) || filepath.Clean(act.TargetResource) != act.TargetResource {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s requires canonical absolute target_resource path (got %q)", act.ID, act.TargetResource), postReboot, legacyPolicy, limitations
		}
		if strings.TrimSpace(act.TargetNamespace) == "" || act.TargetNamespace != plan.MountNamespace {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s target_namespace %q must match plan mount_namespace %q", act.ID, act.TargetNamespace, plan.MountNamespace), postReboot, legacyPolicy, limitations
		}
		if act.ResourceType != "file" && act.ResourceType != "directory" {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s has invalid resource_type %q", act.ID, act.ResourceType), postReboot, legacyPolicy, limitations
		}
		if !act.HasExpectedDevice || act.ExpectedDevice == 0 || !act.HasExpectedInode || act.ExpectedInode == 0 {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s missing mandatory device (%t/%d) or inode (%t/%d) identity", act.ID, act.HasExpectedDevice, act.ExpectedDevice, act.HasExpectedInode, act.ExpectedInode), postReboot, legacyPolicy, limitations
		}
		if !act.HasExpectedMountID || act.ExpectedMountID == 0 {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s missing mandatory mount_id identity (%t/%d)", act.ID, act.HasExpectedMountID, act.ExpectedMountID), postReboot, legacyPolicy, limitations
		}
		if !act.HasExpectedMode || act.ExpectedBeforeMode == 0 || act.ProposedMode == 0 {
			return VerifyIncomparable, fmt.Sprintf("resource-targeted action %s missing mandatory expected_before_mode (%t/%04o) or proposed_mode (%04o)", act.ID, act.HasExpectedMode, act.ExpectedBeforeMode, act.ProposedMode), postReboot, legacyPolicy, limitations
		}
		wantID := domain.Hash(plan.HostID, "file", act.TargetNamespace, fmt.Sprintf("%d:%d", act.ExpectedDevice, act.ExpectedInode), filepath.Clean(act.TargetResource))
		if act.TargetResourceID != wantID {
			return VerifyIncomparable, fmt.Sprintf("action %s target_resource_id %q is inconsistent with planned resource identity (%s dev=%d ino=%d ns=%q)", act.ID, act.TargetResourceID, act.TargetResource, act.ExpectedDevice, act.ExpectedInode, act.TargetNamespace), postReboot, legacyPolicy, limitations
		}
	}

	// 5. Relevant collector coverage check (missing/incomplete coverage -> UNKNOWN).
	if collectorName := requiredCollectorForAction(act); collectorName != "" {
		if !collectorComplete(before, collectorName) || !collectorComplete(after, collectorName) {
			return VerifyUnknownLostVisibility, fmt.Sprintf("required collector %q coverage is missing or incomplete in before or after snapshot", collectorName), postReboot, legacyPolicy, limitations
		}
	}

	return "", "", postReboot, legacyPolicy, limitations
}

func shortFP(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

func requiredCollectorForAction(act Action) string {
	switch act.ResourceType {
	case "file", "directory":
		return "filesystem"
	}
	switch strings.ToLower(strings.TrimSpace(act.Domain)) {
	case "filesystem":
		return "filesystem"
	case "kernel":
		return "kernel"
	case "ssh":
		return "ssh"
	case "firewall":
		return "firewall"
	case "network":
		return "network"
	case "packages":
		return "packages"
	case "container":
		return "process"
	default:
		return ""
	}
}

func collectorComplete(snap *domain.Snapshot, name string) bool {
	if snap == nil || name == "" {
		return false
	}
	found := false
	for _, c := range snap.Coverage {
		if c.Collector == name {
			found = true
			if !c.Complete {
				return false
			}
		}
	}
	return found
}

// Verify compares before and after snapshots for a specific remediation action,
// enforcing same-host binding, compatible profile/scope, chronological ordering,
// and refusing to report VerifyFixed when evidence was lost or target was
// already passing before remediation.
func Verify(before, after *domain.Snapshot, action Action) VerificationResult {
	mode := ModeHistoricalControlComparison
	if action.TargetResourceID != "" || action.ResourceType == "file" || action.ResourceType == "directory" {
		mode = ModeResourcePostureComparison
	}
	res := VerificationResult{
		ActionID:            action.ID,
		VerificationMode:    mode,
		ExecutionProvenance: ProvenanceUnprovenSnapshot,
		ControlID:           action.ControlID,
		TargetResource:      action.TargetResource,
		TargetResourceID:    action.TargetResourceID,
		VerifiedAt:          time.Now().UTC(),
	}
	if before == nil || after == nil {
		res.Status = VerifyUnknownLostVisibility
		res.Detail = "both before and after snapshots are required for remediation verification"
		return res
	}
	res.BeforeScanID = before.ScanID
	res.AfterScanID = after.ScanID
	res.HostID = after.Host.ID

	if before.Host.ID == "" || after.Host.ID == "" || before.Host.ID != after.Host.ID {
		res.Status = VerifyIncomparable
		res.Detail = fmt.Sprintf("cannot verify across different hosts (before=%q after=%q)", before.Host.ID, after.Host.ID)
		return res
	}
	if before.Profile != "" && after.Profile != "" && before.Profile != after.Profile {
		res.Status = VerifyIncomparable
		res.Detail = fmt.Sprintf("scan profile changed (%s -> %s); snapshots are not scope-equivalent", before.Profile, after.Profile)
		return res
	}
	if before.Host.Scope != "" && after.Host.Scope != "" && before.Host.Scope != after.Host.Scope {
		res.Status = VerifyIncomparable
		res.Detail = fmt.Sprintf("host scan scope changed (%s -> %s); snapshots are not scope-equivalent", before.Host.Scope, after.Host.Scope)
		return res
	}
	if !before.Completed.IsZero() && !after.Completed.IsZero() && after.Completed.Before(before.Completed) {
		res.Status = VerifyIncomparable
		res.Detail = "after snapshot timestamp precedes before snapshot timestamp"
		return res
	}

	beforeByID := map[string]domain.ControlResult{}
	for _, c := range before.ControlResults {
		beforeByID[c.ID] = c
	}
	afterByID := map[string]domain.ControlResult{}
	for _, c := range after.ControlResults {
		afterByID[c.ID] = c
	}

	for id, ac := range afterByID {
		if bc, ok := beforeByID[id]; ok {
			if bc.Status == domain.ControlPass && ac.Status == domain.ControlFail {
				res.NewFailures = append(res.NewFailures, id)
			}
			if bc.Status == domain.ControlPass && (ac.Status == domain.ControlUnknown || ac.Status == domain.ControlError) {
				res.LostAssurance = append(res.LostAssurance, id)
			}
		}
	}
	sort.Strings(res.NewFailures)
	sort.Strings(res.LostAssurance)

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
		if !hasB {
			res.Status = VerifyUnknownLostVisibility
			res.Detail = fmt.Sprintf("control %s was absent in before snapshot; cannot establish prior failure", action.ControlID)
			return res
		}
		if !hasA || ac.Status == domain.ControlUnknown || ac.Status == domain.ControlError || ac.Status == domain.ControlNotAssessed {
			res.Status = VerifyUnknownLostVisibility
			res.Detail = fmt.Sprintf("control %s is %s in post-remediation scan; lost visibility never verifies a fix", action.ControlID, ac.Status)
			return res
		}
		// Resource-targeted file/directory actions MUST specify an exact scoped TargetResourceID.
		if (action.ResourceType == "file" || action.ResourceType == "directory") && action.TargetResourceID == "" {
			res.Status = VerifyUnknownLostVisibility
			res.Detail = fmt.Sprintf("resource-targeted action %s on %s lacks exact scoped target_resource_id; refusing aggregate verification", action.ID, action.TargetResource)
			return res
		}
		// When action targets a specific scoped ResourceID, NEVER return VerifyFixed
		// solely from an aggregate transition without verifying the exact target resource!
		if action.TargetResourceID != "" {
			bRO, hasBRO, dupB := findResourceOutcomeStrict(bc.ResourceOutcomes, action.TargetResourceID)
			aRO, hasARO, dupA := findResourceOutcomeStrict(ac.ResourceOutcomes, action.TargetResourceID)
			if dupB || dupA {
				res.Status = VerifyUnknownLostVisibility
				res.Detail = fmt.Sprintf("ambiguous duplicate resource_outcomes for target resource %s (before_dup=%t after_dup=%t); refusing unverified pass", action.TargetResourceID, dupB, dupA)
				return res
			}
			if !hasBRO {
				res.Status = VerifyUnknownLostVisibility
				res.Detail = fmt.Sprintf("target resource %s was absent in before snapshot; cannot establish prior failure", action.TargetResourceID)
				return res
			}
			if !hasARO {
				// Distinguish a replacement resource at the same path from simple lost visibility!
				if action.TargetResource != "" {
					for _, ro := range ac.ResourceOutcomes {
						if ro.ResourceName == action.TargetResource && ro.ResourceID != action.TargetResourceID {
							res.Status = VerifyResourceReplaced
							res.Detail = fmt.Sprintf("target resource %s at %s was replaced by %s; replacement resources are tracked separately and never verify an in-place fix", action.TargetResourceID, action.TargetResource, ro.ResourceID)
							return res
						}
					}
					if action.HasExpectedDevice && action.HasExpectedInode {
						for _, f := range after.Files {
							if filepath.Clean(f.Path) == filepath.Clean(action.TargetResource) && (action.TargetNamespace == "" || f.MountNamespace == "" || f.MountNamespace == action.TargetNamespace) {
								if f.Device != action.ExpectedDevice || f.Inode != action.ExpectedInode {
									res.Status = VerifyResourceReplaced
									res.Detail = fmt.Sprintf("target resource %s at %s was replaced on disk (expected dev=%d ino=%d, actual dev=%d ino=%d)", action.TargetResourceID, action.TargetResource, action.ExpectedDevice, action.ExpectedInode, f.Device, f.Inode)
									return res
								}
							}
						}
					}
				}
				res.Status = VerifyUnknownLostVisibility
				res.Detail = fmt.Sprintf("target resource %s lacks verified post-remediation outcome", action.TargetResourceID)
				return res
			}
			if aRO.Status == domain.ControlUnknown || aRO.Status == domain.ControlError || aRO.Status == domain.ControlNotAssessed {
				res.Status = VerifyUnknownLostVisibility
				res.Detail = fmt.Sprintf("target resource %s lacks verified post-remediation outcome (%s)", action.TargetResourceID, aRO.Status)
				return res
			}
			if bRO.Status == domain.ControlPass && aRO.Status == domain.ControlPass {
				res.Status = VerifyAlreadyPassing
				res.Detail = fmt.Sprintf("target resource %s was already PASS before remediation", action.TargetResourceID)
				return res
			}
			if bRO.Status == domain.ControlPass && aRO.Status == domain.ControlFail {
				res.Status = VerifyRegressed
				res.Detail = fmt.Sprintf("target resource %s regressed PASS -> FAIL", action.TargetResourceID)
				return res
			}
			if bRO.Status == domain.ControlFail && aRO.Status == domain.ControlPass {
				if len(res.NewFailures) > 0 {
					res.Status = VerifyNewIssueIntroduced
					res.Detail = fmt.Sprintf("target resource %s passed, but %d new failure(s) appeared", action.TargetResourceID, len(res.NewFailures))
					return res
				}
				if ac.Status == domain.ControlPass {
					res.Status = VerifyFixed
					res.Detail = fmt.Sprintf("target resource %s and control %s transitioned FAIL -> PASS between snapshots (snapshot comparison does not prove LASA executed the change)", action.TargetResourceID, action.ControlID)
					return res
				}
				res.Status = VerifyPartiallyFixed
				res.Detail = fmt.Sprintf("target resource %s transitioned FAIL -> PASS between snapshots while control %s still fails on other resources (snapshot comparison does not prove LASA executed the change)", action.TargetResourceID, action.ControlID)
				return res
			}
			res.Status = VerifyStillFailing
			res.Detail = fmt.Sprintf("target resource %s remains FAIL (%s)", action.TargetResourceID, aRO.Reason)
			return res
		}

		if bc.Status == domain.ControlPass && ac.Status == domain.ControlPass {
			res.Status = VerifyAlreadyPassing
			res.Detail = fmt.Sprintf("control %s was already PASS before remediation; cannot claim newly fixed", action.ControlID)
			return res
		}
		if bc.Status == domain.ControlPass && ac.Status == domain.ControlFail {
			res.Status = VerifyRegressed
			res.Detail = fmt.Sprintf("control %s regressed PASS -> FAIL (%s)", action.ControlID, ac.Reason)
			return res
		}
		if bc.Status == domain.ControlFail && ac.Status == domain.ControlPass {
			if len(res.NewFailures) > 0 {
				res.Status = VerifyNewIssueIntroduced
				res.Detail = fmt.Sprintf("control %s passed, but %d new failure(s) appeared (%s)", action.ControlID, len(res.NewFailures), strings.Join(res.NewFailures, ", "))
				return res
			}
			res.Status = VerifyFixed
			res.Detail = fmt.Sprintf("control %s transitioned FAIL -> PASS between historical snapshots on host %s (snapshot comparison does not prove LASA executed the change)", action.ControlID, after.Host.ID)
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

func findResourceOutcomeStrict(list []domain.ResourceOutcome, targetResourceID string) (matched domain.ResourceOutcome, found bool, duplicate bool) {
	count := 0
	for _, ro := range list {
		if ro.ResourceID == targetResourceID {
			count++
			if count == 1 {
				matched = ro
				found = true
			} else {
				duplicate = true
			}
		}
	}
	return matched, found, duplicate
}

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

// applyResourceTransition mutates ONLY a uniquely matched scoped target
// resource in the cloned snapshot (requiring explicit device+inode identity
// and rejecting ambiguous or unscoped namespace matches) and refuses to
// recompute aggregate counts from incomplete filesystem inventories.
func applyResourceTransition(snap *domain.Snapshot, act Action) (applied bool, remainingInsecure int) {
	if act.Operation == OpChmodFile || act.Operation == OpChmodDir || (act.ResourceType == "file" || act.ResourceType == "directory") && act.ProposedMode != 0 {
		// Require concrete device+inode identity for resource-specific file/dir transitions.
		if act.ExpectedInode == 0 || act.ExpectedDevice == 0 {
			return false, 0
		}
		var matched []int
		for i := range snap.Files {
			f := &snap.Files[i]
			if f.Path != act.TargetResource {
				continue
			}
			if f.Inode != act.ExpectedInode || f.Device != act.ExpectedDevice {
				continue
			}
			// If either the action or the snapshot file carries a MountNamespace, require exact equality!
			if (act.TargetNamespace != "" || f.MountNamespace != "") && f.MountNamespace != act.TargetNamespace {
				continue
			}
			matched = append(matched, i)
		}
		// Require EXACTLY ONE matching resource (reject 0 or ambiguous multi-matches!).
		if len(matched) != 1 {
			return false, 0
		}
		snap.Files[matched[0]].Mode = (snap.Files[matched[0]].Mode &^ 0o7777) | (act.ProposedMode & 0o7777)
		applied = true

		// Do not recompute aggregate counts from an incomplete filesystem inventory!
		if filesystemCollectorIncomplete(snap) {
			return true, 0
		}
		remSensitive := 0
		remSearchDirs := 0
		for _, f := range snap.Files {
			mode := f.Mode & 0o7777
			isDir := f.Kind == "directory" || (f.Mode&0o170000 == 0o040000)
			if !isDir && (f.Kind == "sudoers" || f.Kind == "service_config" || f.Kind == "authorized_keys" || f.Kind == "cron" || f.Kind == "pam" || f.Kind == "runtime_socket") {
				if (mode&0o002 != 0 || (mode&0o020 != 0 && f.GID != 0)) && f.ReadOnly != domain.Observed {
					remSensitive++
				}
			}
			if isDir && (f.Path == "/usr/bin" || f.Path == "/usr/sbin" || f.Path == "/usr/local/bin" || f.Path == "/usr/local/sbin") {
				if mode&0o022 != 0 {
					remSearchDirs++
				}
			}
		}
		if act.ControlID == "LASA-FS-002" || act.ControlID == "LASA-FS-003" {
			updateObs(snap, "fs.writable_sensitive_count", strconv.Itoa(remSensitive))
			return true, remSensitive
		}
		if act.ControlID == "LASA-FS-004" {
			return true, remSearchDirs
		}
		return true, remSensitive
	}

	// Only simulate single-parameter kernel sysctl observations when the
	// observation already exists in snap. Do NOT fabricate expected values for
	// opaque/multi-factor recommendation-only controls!
	if act.Domain == "kernel" && act.TargetObsKey != "" && act.ProposedObsValue != "" {
		for i := range snap.Observations {
			if snap.Observations[i].Key == act.TargetObsKey && snap.Observations[i].State == domain.Observed {
				snap.Observations[i].Value = act.ProposedObsValue
				snap.Observations[i].Assurance = domain.AssuranceNone // Simulated evidence is NEVER kernel-enforced!
				snap.Observations[i].Source = "counterfactual-sim"
				applied = true
			}
		}
		return applied, 0
	}
	return false, 0
}

func updateObs(snap *domain.Snapshot, key, val string) {
	for i := range snap.Observations {
		if snap.Observations[i].Key == key {
			snap.Observations[i].Value = val
			snap.Observations[i].State = domain.Observed
			snap.Observations[i].Source = "counterfactual-sim"
			snap.Observations[i].Assurance = domain.AssuranceNone
			return
		}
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

func isBuiltinBaseline(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto", "general", "workstation", "server", "hardened", "container", "wsl":
		return true
	default:
		return false
	}
}

// classifyControlTransition enforces the strict risk boundary keeping all
// high-risk operations recommendation-only.
func classifyControlTransition(c domain.ControlResult) (obsKey, proposedVal, op string, executable bool, riskTier, blast string, restart bool) {
	op = OpRecommendationOnly
	executable = false
	riskTier = "medium"
	blast = "medium"

	switch c.Domain {
	case "ssh", "network", "firewall", "auth", "sudo", "services", "packages", "boot", "storage", "mac", "wsl":
		riskTier = "high"
		blast = "high"
		if c.Domain == "boot" || c.Domain == "storage" || c.Domain == "wsl" {
			restart = true
		}
		return "", "", op, executable, riskTier, blast, restart
	case "kernel":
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
		return "", "", op, executable, riskTier, blast, restart
	}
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
