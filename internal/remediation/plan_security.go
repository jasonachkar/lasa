package remediation

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
)

const (
	MaxPlanBytes    = 2 << 20 // 2 MiB hard cap applied BEFORE loading into memory
	MaxPlanActions  = 128
	MaxPlanLifetime = 72 * time.Hour
	MaxClockSkew    = 5 * time.Minute
)

// ApplyOptions enforces mandatory locally derived host binding, explicit
// operator approval, independently trusted target policy, and dry-run defaults.
//
// NOTE: PlanDigest provides tamper detection and binds operator approval to an
// exact plan payload; it does NOT establish publisher authenticity or
// independent authorization.
type ApplyOptions struct {
	LocalHost      *HostBinding // Mandatory; resolved locally when nil in ApplyPlan
	ApprovedDigest string       // Must match verified PlanDigest when DryRun == false
	DryRun         bool
	RecoveryDir    string                 // Independently owned 0700 directory for rollback & journal
	Policy         TrustedOperationPolicy // Independently trusted allowlist policy
	MaxSnapshotAge time.Duration
	Now            func() time.Time
	// SigningKeyDir is an optional absolute 0700 directory containing a LASA
	// Ed25519 signing identity. When set for non-dry-run execution, every
	// durable journal persistence re-signs an authenticated evidence envelope.
	// Authenticated execution fails closed before mutation if signing cannot
	// be performed safely.
	SigningKeyDir string
	// RequireAuthenticatedEvidence refuses non-dry-run mutation when signing
	// material is unavailable. Implies SigningKeyDir must be usable.
	RequireAuthenticatedEvidence bool
}

// ExecutionRecord logs the durable auditable lifecycle of one remediation step.
type ExecutionRecord struct {
	ActionID               string    `json:"action_id"`
	ExecutionID            string    `json:"execution_id,omitempty"`
	AttemptID              string    `json:"attempt_id,omitempty"`
	Operation              string    `json:"operation"`
	TargetResource         string    `json:"target_resource"`
	ResourceType           string    `json:"resource_type,omitempty"`
	DryRun                 bool      `json:"dry_run"`
	State                  string    `json:"state"` // pending, preconditions_verified, recovery_persisted, mutation_intent, mutation_attempted, mutation_verified, mutation_failed, rollback_attempted, rollback_verified, rollback_failed, recovery_required, skipped_recommendation_only
	Status                 string    `json:"status"`
	BeforeMode             string    `json:"before_mode,omitempty"`
	AfterMode              string    `json:"after_mode,omitempty"`
	HasDevice              bool      `json:"has_device,omitempty"`
	Device                 uint64    `json:"device,omitempty"`
	HasInode               bool      `json:"has_inode,omitempty"`
	Inode                  uint64    `json:"inode,omitempty"`
	HasMountID             bool      `json:"has_mount_id,omitempty"`
	MountID                uint64    `json:"mount_id,omitempty"`
	HasFSMagic             bool      `json:"has_fs_magic,omitempty"`
	FSMagic                int64     `json:"fs_magic,omitempty"`
	HasUID                 bool      `json:"has_uid,omitempty"`
	UID                    uint32    `json:"uid,omitempty"`
	HasGID                 bool      `json:"has_gid,omitempty"`
	GID                    uint32    `json:"gid,omitempty"`
	RollbackBundle         string    `json:"rollback_bundle,omitempty"`
	BundleDigest           string    `json:"bundle_digest,omitempty"`
	JournalPath            string    `json:"journal_path,omitempty"`
	SnapshotEvidenceDigest string    `json:"snapshot_evidence_digest,omitempty"`
	MutationAttemptedAt    time.Time `json:"mutation_attempted_at,omitempty"`
	MutationVerifiedAt     time.Time `json:"mutation_verified_at,omitempty"`
	Timestamp              time.Time `json:"timestamp"`
	Detail                 string    `json:"detail"`
}

// ExecutionJournal durably records per-action execution state so partial
// execution outcomes are never lost when a later step fails.
//
// When Lifecycle Events are present they are the authoritative transition
// history. Records are a derived summary that must agree with the latest
// event per attempt. LifecycleHead* fields are the local freshness checkpoint
// for the trusted recovery document (not an independent dual-write store).
type ExecutionJournal struct {
	Schema                  string                    `json:"schema"` // lasa.remediation-journal/v1
	JournalID               string                    `json:"journal_id,omitempty"`
	PlanDigest              string                    `json:"plan_digest"`
	SnapshotEvidenceDigest  string                    `json:"snapshot_evidence_digest,omitempty"`
	HostID                  string                    `json:"host_id"`
	BootID                  string                    `json:"boot_id,omitempty"`
	DryRun                  bool                      `json:"dry_run"`
	StartedAt               time.Time                 `json:"started_at"`
	UpdatedAt               time.Time                 `json:"updated_at"`
	Records                 []ExecutionRecord         `json:"records"`
	Events                  []ExecutionLifecycleEvent `json:"lifecycle_events,omitempty"`
	SuccessorAuthorizations []SuccessorAuthorization  `json:"successor_authorizations,omitempty"`
	LifecycleHeadSequence   uint64                    `json:"lifecycle_head_sequence,omitempty"`
	LifecycleHeadDigest     string                    `json:"lifecycle_head_digest,omitempty"`
	PartialError            string                    `json:"partial_error,omitempty"`
	EvidenceEnvelope        *evidence.Envelope        `json:"evidence_envelope,omitempty"`
}

// Ensure encoding/json is referenced for RawMessage payloads inside envelopes.
var _ = json.RawMessage(nil)

// RollbackBundle preserves verified, tamper-evident private recovery metadata
// for reversible operations inside a trusted 0700 recovery directory.
// Schema lasa.remediation-rollback/v2 adds execution/attempt/journal/snapshot binding.
type RollbackBundle struct {
	Schema                 string    `json:"schema"` // lasa.remediation-rollback/v1 or /v2
	BundleDigest           string    `json:"bundle_digest,omitempty"`
	JournalFile            string    `json:"journal_file,omitempty"` // basename of trusted ExecutionJournal in RecoveryDir
	JournalID              string    `json:"journal_id,omitempty"`
	PlanDigest             string    `json:"plan_digest"`
	SnapshotEvidenceDigest string    `json:"snapshot_evidence_digest,omitempty"`
	HostID                 string    `json:"host_id"`
	BootID                 string    `json:"boot_id"`
	MountNamespace         string    `json:"mount_namespace"`
	UserNamespace          string    `json:"user_namespace"`
	PIDNamespace           string    `json:"pid_namespace"`
	ActionID               string    `json:"action_id"`
	ExecutionID            string    `json:"execution_id,omitempty"`
	AttemptID              string    `json:"attempt_id,omitempty"`
	ControlID              string    `json:"control_id,omitempty"`
	ResourceCategory       string    `json:"resource_category,omitempty"`
	Operation              string    `json:"operation"`
	TargetPath             string    `json:"target_path"`
	Inode                  uint64    `json:"inode"`
	Device                 uint64    `json:"device"`
	FSMagic                int64     `json:"fs_magic"`
	MountID                uint64    `json:"mount_id"`
	UID                    uint32    `json:"uid"`
	GID                    uint32    `json:"gid"`
	OriginalMode           uint32    `json:"original_mode"`
	AppliedMode            uint32    `json:"applied_mode"`
	HasExtendedACL         bool      `json:"has_extended_acl"`
	HasFileCaps            bool      `json:"has_file_caps"`
	State                  string    `json:"state"` // active, rolled_back, rollback_failed
	CreatedAt              time.Time `json:"created_at"`
	RolledBackAt           time.Time `json:"rolled_back_at,omitempty"`
}

const RollbackBundleSchemaV2 = "lasa.remediation-rollback/v2"

// ComputeBundleDigest computes a deterministic SHA-256 digest over immutable
// RollbackBundle fields using integer-preserving canonical JSON.
// Provenance is authenticated by binding this exact digest inside the durable
// ExecutionJournal in the caller-owned 0700 RecoveryDir.
func (b RollbackBundle) ComputeBundleDigest() (string, error) {
	c := b
	c.BundleDigest = ""
	c.State = ""
	c.RolledBackAt = time.Time{}
	digest, _, err := evidence.CanonicalDigest(c)
	return digest, err
}

// ReadBoundedFile reads up to limit bytes before refusing oversized inputs.
func ReadBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied plan or bundle path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %q must be a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("input %q exceeds %d byte cap", path, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("input %q exceeds %d byte cap", path, limit)
	}
	return raw, nil
}

// StrictDecodeJSON decodes a single JSON document, rejecting unknown fields,
// duplicate keys, and trailing JSON documents.
func StrictDecodeJSON(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty JSON payload")
	}
	if err := jsonv2.Unmarshal(trimmed, dst, jsonv2.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("strict JSON decode failed: %w", err)
	}
	return nil
}

// LoadPlanForVerify decodes a remediation plan JSON file strictly and verifies
// its schema and SHA-256 PlanDigest for offline, read-only before/after
// verification without requiring live local host execution privileges.
func LoadPlanForVerify(path string) (Plan, error) {
	raw, err := ReadBoundedFile(path, MaxPlanBytes)
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	if err := StrictDecodeJSON(raw, &p); err != nil {
		return Plan{}, fmt.Errorf("decode remediation plan: %w", err)
	}
	if p.Schema != PlanSchemaVersion {
		return Plan{}, fmt.Errorf("unsupported remediation plan schema %q (expected %s)", p.Schema, PlanSchemaVersion)
	}
	computed, err := p.ComputeDigest()
	if err != nil {
		return Plan{}, fmt.Errorf("compute plan digest: %w", err)
	}
	if p.PlanDigest == "" || !strings.EqualFold(p.PlanDigest, computed) {
		return Plan{}, fmt.Errorf("remediation plan digest mismatch (plan tampered or unsigned)")
	}
	if len(p.Actions) > MaxPlanActions {
		return Plan{}, fmt.Errorf("remediation plan action count %d exceeds cap %d", len(p.Actions), MaxPlanActions)
	}
	return p, nil
}

// LoadAndValidatePlan parses an untrusted remediation plan JSON file with
// bounded reads, strict JSON decoding, mandatory local host binding, and
// independently trusted target policy validation.
func LoadAndValidatePlan(path string, opts ApplyOptions) (Plan, error) {
	raw, err := ReadBoundedFile(path, MaxPlanBytes)
	if err != nil {
		return Plan{}, err
	}
	var p Plan
	if err := StrictDecodeJSON(raw, &p); err != nil {
		return Plan{}, fmt.Errorf("decode remediation plan: %w", err)
	}
	if err := ValidatePlan(p, opts); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// ValidatePlan enforces all security invariants on an untrusted Plan before
// dry-run or execution. Mandatory local host identity verification cannot be omitted.
func ValidatePlan(p Plan, opts ApplyOptions) error {
	if p.Schema != PlanSchemaVersion {
		return fmt.Errorf("unsupported remediation plan schema %q (expected %s)", p.Schema, PlanSchemaVersion)
	}
	if strings.TrimSpace(p.HostID) == "" {
		return fmt.Errorf("remediation plan missing host_id binding")
	}
	if p.OfflineRoot != "" || strings.EqualFold(p.Profile, "offline-root") || strings.EqualFold(p.Profile, "container") {
		return fmt.Errorf("refusing remediation on offline-root or container-view snapshot (profile=%q offline_root=%q)", p.Profile, p.OfflineRoot)
	}
	if opts.LocalHost == nil || strings.TrimSpace(opts.LocalHost.HostID) == "" {
		return fmt.Errorf("mandatory local host identity verification missing; refusing to validate plan without local host binding")
	}
	if p.HostID != opts.LocalHost.HostID {
		return fmt.Errorf("remediation plan host_id mismatch: plan=%s local_host=%s (cross-host execution refused)", p.HostID, opts.LocalHost.HostID)
	}
	hasExecutable := false
	for _, a := range p.Actions {
		if a.Executable {
			hasExecutable = true
			break
		}
	}
	// BootID and mount/user/PID namespaces are MANDATORY (cannot be omitted) whenever any executable action is present!
	if hasExecutable {
		if strings.TrimSpace(p.BootID) == "" || strings.TrimSpace(opts.LocalHost.BootID) == "" {
			return fmt.Errorf("executable remediation plan requires non-empty boot_id binding on both plan and local host")
		}
		if strings.TrimSpace(p.MountNamespace) == "" || strings.TrimSpace(opts.LocalHost.MountNamespace) == "" {
			return fmt.Errorf("executable remediation plan requires non-empty mount_namespace binding on both plan and local host")
		}
		if strings.TrimSpace(p.UserNamespace) == "" || strings.TrimSpace(opts.LocalHost.UserNamespace) == "" {
			return fmt.Errorf("executable remediation plan requires non-empty user_namespace binding on both plan and local host")
		}
		if strings.TrimSpace(p.PIDNamespace) == "" || strings.TrimSpace(opts.LocalHost.PIDNamespace) == "" {
			return fmt.Errorf("executable remediation plan requires non-empty pid_namespace binding on both plan and local host")
		}
	}
	if p.BootID != "" && opts.LocalHost.BootID != "" && p.BootID != opts.LocalHost.BootID {
		return fmt.Errorf("remediation plan boot_id mismatch: plan=%s local_boot=%s (host rebooted since scan)", p.BootID, opts.LocalHost.BootID)
	}
	if p.MountNamespace != "" && opts.LocalHost.MountNamespace != "" && p.MountNamespace != opts.LocalHost.MountNamespace {
		return fmt.Errorf("remediation plan mount namespace mismatch: plan=%s local=%s", p.MountNamespace, opts.LocalHost.MountNamespace)
	}
	if p.UserNamespace != "" && opts.LocalHost.UserNamespace != "" && p.UserNamespace != opts.LocalHost.UserNamespace {
		return fmt.Errorf("remediation plan user namespace mismatch: plan=%s local=%s", p.UserNamespace, opts.LocalHost.UserNamespace)
	}
	if p.PIDNamespace != "" && opts.LocalHost.PIDNamespace != "" && p.PIDNamespace != opts.LocalHost.PIDNamespace {
		return fmt.Errorf("remediation plan pid namespace mismatch: plan=%s local=%s", p.PIDNamespace, opts.LocalHost.PIDNamespace)
	}
	if strings.TrimSpace(p.SnapshotScanID) == "" {
		return fmt.Errorf("remediation plan missing snapshot_scan_id")
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	// Mandatory timestamp presence, ordering, clock-skew, lifetime, and freshness checks.
	if p.CreatedAt.IsZero() || p.ExpiresAt.IsZero() || p.SnapshotCompletedAt.IsZero() {
		return fmt.Errorf("remediation plan requires non-zero created_at, expires_at, and snapshot_completed_at timestamps")
	}
	if p.CreatedAt.After(now.Add(MaxClockSkew)) {
		return fmt.Errorf("remediation plan created_at %s is unreasonably in the future", p.CreatedAt.UTC().Format(time.RFC3339))
	}
	if p.SnapshotCompletedAt.After(now.Add(MaxClockSkew)) {
		return fmt.Errorf("remediation plan snapshot_completed_at %s is unreasonably in the future", p.SnapshotCompletedAt.UTC().Format(time.RFC3339))
	}
	if p.SnapshotCompletedAt.After(p.CreatedAt.Add(MaxClockSkew)) {
		return fmt.Errorf("remediation plan chronological error: snapshot_completed_at is after created_at")
	}
	if !p.ExpiresAt.After(p.CreatedAt) {
		return fmt.Errorf("remediation plan expires_at must be strictly after created_at")
	}
	if p.ExpiresAt.Sub(p.CreatedAt) > MaxPlanLifetime {
		return fmt.Errorf("remediation plan lifetime %s exceeds maximum %s", p.ExpiresAt.Sub(p.CreatedAt), MaxPlanLifetime)
	}
	if now.After(p.ExpiresAt) {
		return fmt.Errorf("remediation plan expired at %s", p.ExpiresAt.UTC().Format(time.RFC3339))
	}
	maxAge := opts.MaxSnapshotAge
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	if now.Sub(p.SnapshotCompletedAt) > maxAge {
		return fmt.Errorf("remediation plan snapshot is stale (%s old; max %s)", now.Sub(p.SnapshotCompletedAt).Round(time.Minute), maxAge)
	}

	// Verify plan integrity digest (integrity + approval binding, NOT independent authorization).
	computed, err := p.ComputeDigest()
	if err != nil {
		return fmt.Errorf("compute plan digest: %w", err)
	}
	if p.PlanDigest == "" || !strings.EqualFold(p.PlanDigest, computed) {
		return fmt.Errorf("remediation plan digest mismatch (plan tampered or unsigned)")
	}
	if !opts.DryRun {
		if strings.TrimSpace(opts.ApprovedDigest) == "" {
			return fmt.Errorf("explicit approval required: pass --approve-digest %s to execute plan", computed)
		}
		if !strings.EqualFold(strings.TrimSpace(opts.ApprovedDigest), computed) {
			return fmt.Errorf("approved digest %q does not match verified plan digest %q", opts.ApprovedDigest, computed)
		}
	}

	if len(p.Actions) > MaxPlanActions {
		return fmt.Errorf("remediation plan action count %d exceeds cap %d", len(p.Actions), MaxPlanActions)
	}

	seenIDs := map[string]bool{}
	seenTargets := map[string]string{}
	for _, a := range p.Actions {
		if strings.TrimSpace(a.ID) == "" {
			return fmt.Errorf("remediation action missing id")
		}
		if seenIDs[a.ID] {
			return fmt.Errorf("duplicate remediation action id %q", a.ID)
		}
		seenIDs[a.ID] = true
		if a.Platform != "linux" {
			return fmt.Errorf("action %s has unsupported platform %q (expected linux)", a.ID, a.Platform)
		}
		// Reject contradictory metadata combinations regardless of self-declared fields.
		if a.Executable && a.RecommendationOnly {
			return fmt.Errorf("action %s has contradictory executable=true and recommendation_only=true", a.ID)
		}
		if a.Executable && a.RiskTier != "low" {
			return fmt.Errorf("action %s declares risk_tier=%q and cannot be executable", a.ID, a.RiskTier)
		}
		if a.Executable && !a.Reversible {
			return fmt.Errorf("action %s is marked non-reversible and cannot be executable", a.ID)
		}
		if a.Executable {
			switch a.Operation {
			case OpChmodFile:
				if a.ResourceType != "file" {
					return fmt.Errorf("action %s operation chmod_file requires resource_type=file (got %q)", a.ID, a.ResourceType)
				}
			case OpChmodDir:
				if a.ResourceType != "directory" {
					return fmt.Errorf("action %s operation chmod_dir requires resource_type=directory (got %q)", a.ID, a.ResourceType)
				}
			default:
				return fmt.Errorf("action %s uses non-allowlisted executable operation %q (arbitrary commands forbidden)", a.ID, a.Operation)
			}
			if !a.HasExpectedInode || a.ExpectedInode == 0 || !a.HasExpectedDevice || a.ExpectedDevice == 0 {
				return fmt.Errorf("action %s missing mandatory explicit expected_inode (%t/%d) or expected_device (%t/%d) identity binding", a.ID, a.HasExpectedInode, a.ExpectedInode, a.HasExpectedDevice, a.ExpectedDevice)
			}
			if !a.HasExpectedUID || !a.HasExpectedGID {
				return fmt.Errorf("action %s missing mandatory explicit ownership binding (has_expected_uid=%t has_expected_gid=%t)", a.ID, a.HasExpectedUID, a.HasExpectedGID)
			}
			if !a.HasExpectedMode || a.ExpectedBeforeMode == 0 {
				return fmt.Errorf("action %s missing mandatory explicit expected_before_mode binding (has_expected_mode=%t mode=%04o)", a.ID, a.HasExpectedMode, a.ExpectedBeforeMode)
			}
			if !a.HasExpectedFSType || a.ExpectedFSType == 0 {
				return fmt.Errorf("action %s missing mandatory explicit expected_fs_type binding (has_expected_fs_type=%t fs_type=0x%x)", a.ID, a.HasExpectedFSType, a.ExpectedFSType)
			}
			if !a.HasExpectedMountID || a.ExpectedMountID == 0 {
				return fmt.Errorf("action %s missing mandatory explicit expected_mount_id binding (has_expected_mount_id=%t mount_id=%d)", a.ID, a.HasExpectedMountID, a.ExpectedMountID)
			}
			if a.TargetNamespace != "" && a.TargetNamespace != p.MountNamespace {
				return fmt.Errorf("action %s target_namespace %q does not match plan mount_namespace %q", a.ID, a.TargetNamespace, p.MountNamespace)
			}
			if a.ResourceCategory != "search_dir" && a.ResourceCategory != "sensitive_file" {
				return fmt.Errorf("action %s has unsupported resource_category %q (expected search_dir or sensitive_file)", a.ID, a.ResourceCategory)
			}
			if strings.TrimSpace(a.ControlID) == "" {
				return fmt.Errorf("action %s missing control_id finding binding", a.ID)
			}
			if prev, dup := seenTargets[a.TargetResource]; dup {
				return fmt.Errorf("conflicting executable actions %s and %s target the same resource %q", prev, a.ID, a.TargetResource)
			}
			seenTargets[a.TargetResource] = a.ID
			if err := ValidateTargetPathPolicy(opts.Policy, a); err != nil {
				return err
			}
		}
	}
	// Validate dependency and conflict references point to real action IDs without cycles.
	depsByID := make(map[string][]string, len(p.Actions))
	for _, a := range p.Actions {
		for _, dep := range a.Dependencies {
			if dep == a.ID || !seenIDs[dep] {
				return fmt.Errorf("action %s references invalid dependency %q", a.ID, dep)
			}
		}
		depsByID[a.ID] = a.Dependencies
		for _, conf := range a.Conflicts {
			if conf == a.ID || !seenIDs[conf] {
				return fmt.Errorf("action %s references invalid conflict %q", a.ID, conf)
			}
			if a.Executable {
				return fmt.Errorf("action %s declares active conflict with %q; resolve conflicts before execution", a.ID, conf)
			}
		}
	}
	visitState := make(map[string]uint8, len(p.Actions)) // 0=unvisited, 1=visiting, 2=visited
	var hasCycle func(string) bool
	hasCycle = func(id string) bool {
		visitState[id] = 1
		for _, dep := range depsByID[id] {
			switch visitState[dep] {
			case 1:
				return true
			case 0:
				if hasCycle(dep) {
					return true
				}
			}
		}
		visitState[id] = 2
		return false
	}
	for _, a := range p.Actions {
		if visitState[a.ID] == 0 && hasCycle(a.ID) {
			return fmt.Errorf("dependency cycle detected involving action %q", a.ID)
		}
	}
	return nil
}
