package remediation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const MaxPlanBytes = 2 << 20 // 2 MiB cap for untrusted remediation plans

// ApplyOptions enforces explicit operator authorization, host binding,
// plan freshness, and dry-run separation before any controlled mutation.
type ApplyOptions struct {
	HostID          string
	ApprovedDigest  string // Must match Plan.PlanDigest when DryRun == false
	DryRun          bool
	RecoveryDir     string // Private directory (0700) for rollback bundles
	MaxSnapshotAge  time.Duration
	Now             func() time.Time
}

// ExecutionRecord logs the auditable outcome of one controlled remediation step.
type ExecutionRecord struct {
	ActionID        string    `json:"action_id"`
	Operation       string    `json:"operation"`
	TargetResource  string    `json:"target_resource"`
	DryRun          bool      `json:"dry_run"`
	Status          string    `json:"status"` // dry_run_ok, applied_verified, rolled_back, skipped_recommendation_only, rejected
	BeforeMode      string    `json:"before_mode,omitempty"`
	AfterMode       string    `json:"after_mode,omitempty"`
	RollbackBundle  string    `json:"rollback_bundle,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	Detail          string    `json:"detail"`
}

// RollbackBundle preserves private recovery metadata for reversible operations.
type RollbackBundle struct {
	Schema       string    `json:"schema"` // lasa.remediation-rollback/v1
	PlanDigest   string    `json:"plan_digest"`
	HostID       string    `json:"host_id"`
	ActionID     string    `json:"action_id"`
	Operation    string    `json:"operation"`
	TargetPath   string    `json:"target_path"`
	Inode        uint64    `json:"inode"`
	Device       uint64    `json:"device"`
	OriginalMode uint32    `json:"original_mode"`
	AppliedMode  uint32    `json:"applied_mode"`
	CreatedAt    time.Time `json:"created_at"`
}

// LoadAndValidatePlan parses an untrusted remediation plan JSON file and
// validates its schema, host binding, expiry, snapshot freshness, digest, and
// operation allowlist.
func LoadAndValidatePlan(path string, opts ApplyOptions) (Plan, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- explicitly operator-supplied plan path
	if err != nil {
		return Plan{}, err
	}
	if len(raw) > MaxPlanBytes {
		return Plan{}, fmt.Errorf("remediation plan exceeds %d byte cap", MaxPlanBytes)
	}
	var p Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return Plan{}, fmt.Errorf("decode remediation plan: %w", err)
	}
	if err := ValidatePlan(p, opts); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// ValidatePlan enforces all security invariants on an untrusted Plan before
// dry-run or execution.
func ValidatePlan(p Plan, opts ApplyOptions) error {
	if p.Schema != PlanSchemaVersion {
		return fmt.Errorf("unsupported remediation plan schema %q (expected %s)", p.Schema, PlanSchemaVersion)
	}
	if strings.TrimSpace(p.HostID) == "" {
		return fmt.Errorf("remediation plan missing host_id binding")
	}
	if opts.HostID != "" && p.HostID != opts.HostID {
		return fmt.Errorf("remediation plan host_id mismatch: plan=%s current_host=%s (refusing cross-host execution)", p.HostID, opts.HostID)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	if !p.ExpiresAt.IsZero() && now.After(p.ExpiresAt) {
		return fmt.Errorf("remediation plan expired at %s", p.ExpiresAt.UTC().Format(time.RFC3339))
	}
	maxAge := opts.MaxSnapshotAge
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	if !p.SnapshotCompletedAt.IsZero() && now.Sub(p.SnapshotCompletedAt) > maxAge {
		return fmt.Errorf("remediation plan snapshot is stale (%s old; max %s)", now.Sub(p.SnapshotCompletedAt).Round(time.Minute), maxAge)
	}
	computed, err := p.ComputeDigest()
	if err != nil {
		return fmt.Errorf("compute plan digest: %w", err)
	}
	if p.PlanDigest == "" || !strings.EqualFold(p.PlanDigest, computed) {
		return fmt.Errorf("remediation plan digest mismatch (plan tampered or unsigned)")
	}
	// Digest does not independently establish authorization: non-dry-run requires
	// explicit operator approval of the exact verified plan digest!
	if !opts.DryRun {
		if strings.TrimSpace(opts.ApprovedDigest) == "" {
			return fmt.Errorf("explicit approval required: pass --approve-digest %s to execute plan", computed)
		}
		if !strings.EqualFold(strings.TrimSpace(opts.ApprovedDigest), computed) {
			return fmt.Errorf("approved digest %q does not match verified plan digest %q", opts.ApprovedDigest, computed)
		}
	}

	for _, a := range p.Actions {
		if a.Executable {
			switch a.Operation {
			case OpChmodFile, OpChmodDir:
				if !filepath.IsAbs(a.TargetResource) || strings.Contains(a.TargetResource, "..") || strings.ContainsRune(a.TargetResource, 0) {
					return fmt.Errorf("action %s target path %q is invalid", a.ID, a.TargetResource)
				}
				if a.ExpectedInode == 0 {
					return fmt.Errorf("action %s missing expected_inode identity binding", a.ID)
				}
				if a.ProposedMode == 0 || a.ProposedMode > 0o7777 {
					return fmt.Errorf("action %s has invalid proposed_mode %04o", a.ID, a.ProposedMode)
				}
				if a.RiskTier == "high" {
					return fmt.Errorf("action %s is high-risk and cannot be marked executable", a.ID)
				}
			default:
				return fmt.Errorf("action %s uses non-allowlisted executable operation %q (arbitrary commands forbidden)", a.ID, a.Operation)
			}
		}
	}
	return nil
}

func saveRollbackBundle(dir string, bundle RollbackBundle) (string, error) {
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "lasa-remediation-recovery")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("rollback-%s-%d.json", bundle.ActionID, bundle.CreatedAt.UnixNano())
	dest := filepath.Join(dir, name)
	if err := os.WriteFile(dest, raw, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}
