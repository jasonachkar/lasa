package remediation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
)

const (
	LifecycleEventSchemaV1    = "lasa.remediation-lifecycle-event/v1"
	LifecycleCheckpointSchema = "lasa.remediation-lifecycle-checkpoint/v1"
	SuccessorAuthSchemaV1     = "lasa.evidence-successor-authorization/v1"
)

// ExecutionLifecycleEvent is an immutable authenticated transition record.
// Current per-attempt state is derived from the validated event history.
type ExecutionLifecycleEvent struct {
	Schema              string             `json:"schema"`
	JournalID           string             `json:"journal_id"`
	ExecutionID         string             `json:"execution_id"`
	AttemptID           string             `json:"attempt_id"`
	ActionID            string             `json:"action_id"`
	Sequence            uint64             `json:"sequence"`
	PreviousEventDigest string             `json:"previous_event_digest,omitempty"`
	PlanDigest          string             `json:"plan_digest"`
	SnapshotDigest      string             `json:"snapshot_evidence_digest"`
	HostID              string             `json:"host_id"`
	BootID              string             `json:"boot_id"`
	MountNamespace      string             `json:"mount_namespace,omitempty"`
	UserNamespace       string             `json:"user_namespace,omitempty"`
	PIDNamespace        string             `json:"pid_namespace,omitempty"`
	State               string             `json:"state"`
	RecordedAt          time.Time          `json:"recorded_at"`
	TargetResource      string             `json:"target_resource"`
	ResourceType        string             `json:"resource_type,omitempty"`
	Operation           string             `json:"operation,omitempty"`
	HasDevice           bool               `json:"has_device,omitempty"`
	Device              uint64             `json:"device,omitempty"`
	HasInode            bool               `json:"has_inode,omitempty"`
	Inode               uint64             `json:"inode,omitempty"`
	HasMountID          bool               `json:"has_mount_id,omitempty"`
	MountID             uint64             `json:"mount_id,omitempty"`
	HasFSMagic          bool               `json:"has_fs_magic,omitempty"`
	FSMagic             int64              `json:"fs_magic,omitempty"`
	HasUID              bool               `json:"has_uid,omitempty"`
	UID                 uint32             `json:"uid,omitempty"`
	HasGID              bool               `json:"has_gid,omitempty"`
	GID                 uint32             `json:"gid,omitempty"`
	BeforeMode          string             `json:"before_mode,omitempty"`
	AfterMode           string             `json:"after_mode,omitempty"`
	BundleDigest        string             `json:"bundle_digest,omitempty"`
	BundleFile          string             `json:"bundle_file,omitempty"`
	Detail              string             `json:"detail,omitempty"`
	EvidenceEnvelope    *evidence.Envelope `json:"evidence_envelope,omitempty"`
}

// LifecycleCheckpoint is an independently persisted authoritative local head
// for current-state freshness checks (separate from the journal artifact).
type LifecycleCheckpoint struct {
	Schema            string    `json:"schema"`
	JournalID         string    `json:"journal_id"`
	JournalFile       string    `json:"journal_file"`
	ExecutionID       string    `json:"execution_id,omitempty"`
	AttemptID         string    `json:"attempt_id,omitempty"`
	LatestSequence    uint64    `json:"latest_sequence"`
	LatestEventDigest string    `json:"latest_event_digest"`
	LifecycleStatus   string    `json:"lifecycle_status"`
	SigningKeyID      string    `json:"signing_key_id,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Freshness classifications for current-state vs historical verification.
const (
	FreshnessCurrentAuthoritative = "current_authoritative_local_lifecycle"
	FreshnessHistoricalArtifact   = "authenticated_historical_artifact"
	FreshnessSuperseded           = "superseded_lifecycle"
	FreshnessStale                = "stale_artifact"
	FreshnessUnavailable          = "freshness_unavailable"
)

// legalTransitions enumerates permitted lifecycle state transitions for a
// single execution attempt. Empty from-state "" is only valid for the first
// event of an attempt.
var legalTransitions = map[string]map[string]struct{}{
	"": {
		"pending":                     {},
		"skipped_recommendation_only": {},
	},
	"pending": {
		"preconditions_verified":      {},
		"mutation_failed":             {},
		"skipped_recommendation_only": {},
	},
	"preconditions_verified": {
		"recovery_persisted": {},
		"mutation_failed":    {},
	},
	"recovery_persisted": {
		"mutation_intent": {},
		"mutation_failed": {},
	},
	"mutation_intent": {
		"mutation_attempted":      {},
		"mutation_never_occurred": {},
		"recovery_required":       {},
		"mutation_failed":         {},
	},
	"mutation_attempted": {
		"mutation_verified":  {},
		"mutation_failed":    {},
		"rollback_attempted": {},
		"recovery_required":  {},
	},
	"mutation_verified": {
		"rollback_attempted": {},
	},
	"mutation_failed":             {},
	"mutation_never_occurred":     {},
	"skipped_recommendation_only": {},
	"recovery_required": {
		"rollback_attempted":      {},
		"mutation_never_occurred": {},
	},
	"rollback_attempted": {
		"rollback_verified": {},
		"rollback_failed":   {},
	},
	"rollback_verified": {},
	"rollback_failed": {
		"rollback_attempted": {},
	},
}

// ValidateLifecycleTransition reports whether from→to is a permitted attempt transition.
func ValidateLifecycleTransition(from, to string) error {
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	if to == "" {
		return fmt.Errorf("lifecycle transition target state is empty")
	}
	allowed, ok := legalTransitions[from]
	if !ok {
		return fmt.Errorf("lifecycle transition from unknown state %q", from)
	}
	if _, ok := allowed[to]; !ok {
		return fmt.Errorf("illegal lifecycle transition %q -> %q", from, to)
	}
	return nil
}

// CanonicalLifecycleEventBody returns deterministic JSON with envelope stripped.
func CanonicalLifecycleEventBody(ev ExecutionLifecycleEvent) ([]byte, error) {
	body := ev
	body.EvidenceEnvelope = nil
	return evidence.CanonicalJSON(body)
}

// LifecycleEventDigest returns SHA-256 hex of the unsigned event body.
func LifecycleEventDigest(ev ExecutionLifecycleEvent) (string, error) {
	raw, err := CanonicalLifecycleEventBody(ev)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// LifecycleValidationOptions controls how strict ValidateLifecycleHistory is.
type LifecycleValidationOptions struct {
	RequireAuthenticated bool
	Trust                evidence.TrustStore
	ExpectedOuterKeyID   string
}

// ValidateLifecycleHistory validates the authoritative event chain.
// When RequireAuthenticated is set, missing history is rejected and every
// event must carry a trusted envelope bound to the event body.
func ValidateLifecycleHistory(j ExecutionJournal, opts LifecycleValidationOptions) error {
	if opts.RequireAuthenticated {
		if len(j.Events) == 0 {
			return fmt.Errorf("authenticated verification requires lifecycle event history")
		}
		if strings.TrimSpace(j.JournalID) == "" {
			return fmt.Errorf("authenticated journal missing journal_id")
		}
		if j.LifecycleHeadSequence == 0 || strings.TrimSpace(j.LifecycleHeadDigest) == "" {
			return fmt.Errorf("authenticated journal missing lifecycle head sequence/digest")
		}
	}
	if len(j.Events) == 0 {
		return nil // legacy unsigned / limited historical path
	}
	journalID := strings.TrimSpace(j.JournalID)
	if journalID == "" {
		return fmt.Errorf("journal with lifecycle events is missing journal_id")
	}
	if strings.TrimSpace(j.PlanDigest) == "" {
		return fmt.Errorf("journal plan_digest is required when lifecycle events are present")
	}
	if strings.TrimSpace(j.SnapshotEvidenceDigest) == "" {
		return fmt.Errorf("journal snapshot_evidence_digest is required when lifecycle events are present")
	}
	if strings.TrimSpace(j.HostID) == "" || strings.TrimSpace(j.BootID) == "" {
		return fmt.Errorf("journal host_id and boot_id are required when lifecycle events are present")
	}

	var prevDigest string
	var prevSeq uint64
	var prevAt time.Time
	attemptState := map[string]string{}
	attemptAction := map[string]string{}
	attemptExec := map[string]string{}
	seenAttemptTerminal := map[string]bool{}

	for i, ev := range j.Events {
		if ev.Schema != LifecycleEventSchemaV1 {
			return fmt.Errorf("lifecycle event[%d] unsupported schema %q", i, ev.Schema)
		}
		if strings.TrimSpace(ev.JournalID) != journalID {
			return fmt.Errorf("lifecycle event[%d] journal_id mismatch", i)
		}
		if strings.TrimSpace(ev.ExecutionID) == "" || strings.TrimSpace(ev.AttemptID) == "" {
			return fmt.Errorf("lifecycle event[%d] missing explicit execution_id/attempt_id", i)
		}
		if strings.TrimSpace(ev.ActionID) == "" {
			return fmt.Errorf("lifecycle event[%d] missing action_id", i)
		}
		if ev.State != "skipped_recommendation_only" {
			if strings.TrimSpace(ev.PlanDigest) == "" || ev.PlanDigest != j.PlanDigest {
				return fmt.Errorf("lifecycle event[%d] plan_digest missing or mismatched", i)
			}
			if strings.TrimSpace(ev.SnapshotDigest) == "" || ev.SnapshotDigest != j.SnapshotEvidenceDigest {
				return fmt.Errorf("lifecycle event[%d] snapshot_evidence_digest missing or mismatched", i)
			}
			if ev.HostID != j.HostID || ev.BootID != j.BootID {
				return fmt.Errorf("lifecycle event[%d] host/boot identity mismatch", i)
			}
		}
		if ev.Sequence == 0 {
			return fmt.Errorf("lifecycle event[%d] sequence must be >= 1", i)
		}
		if i == 0 {
			if ev.Sequence != 1 {
				return fmt.Errorf("lifecycle event[0] sequence must be 1, got %d", ev.Sequence)
			}
			if strings.TrimSpace(ev.PreviousEventDigest) != "" {
				return fmt.Errorf("lifecycle event[0] must not carry previous_event_digest")
			}
		} else {
			if ev.Sequence != prevSeq+1 {
				return fmt.Errorf("lifecycle event[%d] sequence %d is not prev+1 (%d)", i, ev.Sequence, prevSeq)
			}
			if !strings.EqualFold(strings.TrimSpace(ev.PreviousEventDigest), prevDigest) {
				return fmt.Errorf("lifecycle event[%d] previous_event_digest mismatch", i)
			}
			if !ev.RecordedAt.IsZero() && !prevAt.IsZero() && ev.RecordedAt.Before(prevAt) {
				return fmt.Errorf("lifecycle event[%d] recorded_at precedes previous event", i)
			}
		}
		if ev.RecordedAt.IsZero() {
			return fmt.Errorf("lifecycle event[%d] missing recorded_at", i)
		}

		attemptKey := ev.AttemptID
		if seenAttemptTerminal[attemptKey] {
			return fmt.Errorf("lifecycle event[%d] reuses completed attempt %q", i, attemptKey)
		}
		if a, ok := attemptAction[attemptKey]; ok && a != ev.ActionID {
			return fmt.Errorf("lifecycle event[%d] attempt %q associated with multiple actions", i, attemptKey)
		}
		if e, ok := attemptExec[attemptKey]; ok && e != ev.ExecutionID {
			return fmt.Errorf("lifecycle event[%d] attempt %q associated with multiple execution identities", i, attemptKey)
		}
		attemptAction[attemptKey] = ev.ActionID
		attemptExec[attemptKey] = ev.ExecutionID

		from := attemptState[attemptKey]
		if err := ValidateLifecycleTransition(from, ev.State); err != nil {
			return fmt.Errorf("lifecycle event[%d]: %w", i, err)
		}

		if opts.RequireAuthenticated {
			if ev.EvidenceEnvelope == nil {
				return fmt.Errorf("lifecycle event[%d] missing evidence envelope", i)
			}
			if ev.EvidenceEnvelope.Sequence != ev.Sequence {
				return fmt.Errorf("lifecycle event[%d] envelope sequence mismatch", i)
			}
			wantPrev := ev.PreviousEventDigest
			if ev.EvidenceEnvelope.PreviousDigest != wantPrev {
				return fmt.Errorf("lifecycle event[%d] envelope previous_digest mismatch", i)
			}
		}

		digest, err := LifecycleEventDigest(ev)
		if err != nil {
			return fmt.Errorf("lifecycle event[%d] digest: %w", i, err)
		}
		attemptState[attemptKey] = ev.State
		if isTerminalLifecycleState(ev.State) {
			seenAttemptTerminal[attemptKey] = true
		}
		prevDigest = digest
		prevSeq = ev.Sequence
		prevAt = ev.RecordedAt
	}

	if j.LifecycleHeadSequence != prevSeq {
		return fmt.Errorf("lifecycle head sequence %d does not match last event sequence %d", j.LifecycleHeadSequence, prevSeq)
	}
	if !strings.EqualFold(j.LifecycleHeadDigest, prevDigest) {
		return fmt.Errorf("lifecycle head digest mismatch")
	}

	if opts.RequireAuthenticated {
		if err := authenticateLifecycleEventsWithSuccessors(j, opts.Trust); err != nil {
			return err
		}
		if opts.ExpectedOuterKeyID != "" && len(j.Events) > 0 {
			lastEnv := j.Events[len(j.Events)-1].EvidenceEnvelope
			if lastEnv == nil || lastEnv.KeyID != opts.ExpectedOuterKeyID {
				gotID := ""
				if lastEnv != nil {
					gotID = lastEnv.KeyID
				}
				return fmt.Errorf("outer journal signer %q does not match terminal lifecycle event signer %q", opts.ExpectedOuterKeyID, gotID)
			}
		}
	}

	// Derived records must exactly match authoritative event-derived fields.
	for i, rec := range j.Records {
		aid := strings.TrimSpace(rec.AttemptID)
		if aid == "" {
			aid = strings.TrimSpace(rec.ExecutionID)
		}
		if aid == "" {
			if opts.RequireAuthenticated {
				return fmt.Errorf("derived record[%d] missing attempt/execution identity", i)
			}
			continue
		}
		latest, ok := attemptState[aid]
		if !ok {
			if opts.RequireAuthenticated {
				return fmt.Errorf("derived record[%d] attempt %q has no lifecycle events", i, aid)
			}
			continue
		}
		if err := recordMatchesLifecycleHead(j, rec, aid, latest); err != nil {
			return fmt.Errorf("derived record[%d]: %w", i, err)
		}
	}
	return nil
}

func recordMatchesLifecycleHead(j ExecutionJournal, rec ExecutionRecord, attemptID, latestState string) error {
	if rec.State != latestState {
		return fmt.Errorf("state %q disagrees with lifecycle head %q", rec.State, latestState)
	}
	var head *ExecutionLifecycleEvent
	for i := len(j.Events) - 1; i >= 0; i-- {
		if j.Events[i].AttemptID == attemptID {
			head = &j.Events[i]
			break
		}
	}
	if head == nil {
		return fmt.Errorf("no head event for attempt %q", attemptID)
	}
	if rec.ActionID != head.ActionID {
		return fmt.Errorf("action_id mismatch with lifecycle head")
	}
	if rec.ExecutionID != "" && rec.ExecutionID != head.ExecutionID {
		return fmt.Errorf("execution_id mismatch with lifecycle head")
	}
	if rec.AttemptID != "" && rec.AttemptID != head.AttemptID {
		return fmt.Errorf("attempt_id mismatch with lifecycle head")
	}
	if rec.Operation != "" && head.Operation != "" && rec.Operation != head.Operation {
		return fmt.Errorf("operation mismatch with lifecycle head")
	}
	if rec.TargetResource != "" && head.TargetResource != "" && rec.TargetResource != head.TargetResource {
		return fmt.Errorf("target_resource mismatch with lifecycle head")
	}
	if rec.BeforeMode != "" && head.BeforeMode != "" && rec.BeforeMode != head.BeforeMode {
		return fmt.Errorf("before_mode mismatch with lifecycle head")
	}
	if rec.AfterMode != "" && head.AfterMode != "" && rec.AfterMode != head.AfterMode {
		return fmt.Errorf("after_mode mismatch with lifecycle head")
	}
	if rec.HasDevice && head.HasDevice && rec.Device != head.Device {
		return fmt.Errorf("device mismatch with lifecycle head")
	}
	if rec.HasInode && head.HasInode && rec.Inode != head.Inode {
		return fmt.Errorf("inode mismatch with lifecycle head")
	}
	if rec.BundleDigest != "" && head.BundleDigest != "" && !strings.EqualFold(rec.BundleDigest, head.BundleDigest) {
		return fmt.Errorf("bundle_digest mismatch with lifecycle head")
	}
	return nil
}

func isTerminalLifecycleState(state string) bool {
	switch state {
	case "mutation_failed", "mutation_never_occurred",
		"rollback_verified", "skipped_recommendation_only":
		return true
	default:
		return false
	}
}

// AuthenticateLifecycleEvents verifies each signed lifecycle event, enforcing
// host_id binding and strict single-signer continuity across the lifecycle chain.
func AuthenticateLifecycleEvents(events []ExecutionLifecycleEvent, trust evidence.TrustStore) error {
	return authenticateLifecycleEventsWithSuccessors(ExecutionJournal{Events: events}, trust)
}

func authenticateLifecycleEventsWithSuccessors(j ExecutionJournal, trust evidence.TrustStore) error {
	expectedKeyID := ""
	for i, ev := range j.Events {
		if ev.EvidenceEnvelope == nil {
			return fmt.Errorf("lifecycle event[%d] missing evidence envelope", i)
		}
		env := *ev.EvidenceEnvelope
		vr := evidence.VerifyEnvelope(env, evidence.PayloadJournalEvent, trust)
		if !vr.Trusted {
			return fmt.Errorf("lifecycle event[%d] authentication failed: %s", i, vr.Status)
		}
		if ev.HostID == "" || env.HostID != ev.HostID {
			return fmt.Errorf("lifecycle event[%d] envelope host_id %q does not match event host_id %q", i, env.HostID, ev.HostID)
		}
		if expectedKeyID == "" {
			expectedKeyID = env.KeyID
		} else if env.KeyID != expectedKeyID {
			if !hasValidSuccessorGrant(j, expectedKeyID, env.KeyID, trust, ev.RecordedAt) {
				return fmt.Errorf("lifecycle event[%d] signer discontinuity: expected key %q, got %q", i, expectedKeyID, env.KeyID)
			}
			expectedKeyID = env.KeyID
		}
		var signed ExecutionLifecycleEvent
		if err := StrictDecodeJSON(env.Payload, &signed); err != nil {
			return fmt.Errorf("lifecycle event[%d] signed payload decode: %w", i, err)
		}
		if signed.EvidenceEnvelope != nil {
			return fmt.Errorf("lifecycle event[%d] nested envelope rejected", i)
		}
		outerBody, err := CanonicalLifecycleEventBody(ev)
		if err != nil {
			return err
		}
		signedBody, err := CanonicalLifecycleEventBody(signed)
		if err != nil {
			return err
		}
		if !bytes.Equal(outerBody, signedBody) {
			return fmt.Errorf("lifecycle event[%d] signed payload mismatch", i)
		}
	}
	return nil
}

func hasValidSuccessorGrant(j ExecutionJournal, originalKeyID, successorKeyID string, trust evidence.TrustStore, at time.Time) bool {
	if len(j.SuccessorAuthorizations) == 0 {
		return false
	}
	scope := HostBinding{HostID: j.HostID, BootID: j.BootID}
	for _, auth := range j.SuccessorAuthorizations {
		if err := validateSuccessorAuthorizationRecord(auth, originalKeyID, successorKeyID, j, scope, trust, at); err == nil {
			return true
		}
	}
	return false
}

// appendSignedLifecycleEvent appends exactly one actual transition.
// It never synthesizes intermediate events.
// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func appendSignedLifecycleEvent(j *ExecutionJournal, rec ExecutionRecord, kp *evidence.KeyPair, now time.Time, scope HostBinding) error {
	if j == nil {
		return fmt.Errorf("journal unavailable")
	}
	if strings.TrimSpace(j.JournalID) == "" {
		return fmt.Errorf("journal_id required before appending lifecycle events")
	}
	if strings.TrimSpace(rec.ExecutionID) == "" || strings.TrimSpace(rec.AttemptID) == "" {
		return fmt.Errorf("explicit execution_id and attempt_id required before recording lifecycle events")
	}
	from := latestAttemptState(*j, rec.AttemptID)
	if from == rec.State {
		return nil
	}
	if err := ValidateLifecycleTransition(from, rec.State); err != nil {
		return err
	}
	return appendOneLifecycleEvent(j, rec, kp, now, scope)
}

// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func appendOneLifecycleEvent(j *ExecutionJournal, rec ExecutionRecord, kp *evidence.KeyPair, now time.Time, scope HostBinding) error {
	seq := uint64(len(j.Events) + 1)
	prevDigest := ""
	if len(j.Events) > 0 {
		d, err := LifecycleEventDigest(j.Events[len(j.Events)-1])
		if err != nil {
			return err
		}
		prevDigest = d
	}
	ev := buildLifecycleEvent(*j, rec, seq, prevDigest, now, scope)
	// Strip fields not yet established at this stage.
	ev = scrubEventForState(ev)
	if kp != nil {
		unsigned := ev
		unsigned.EvidenceEnvelope = nil
		env, err := evidence.SignPayload(kp, evidence.PayloadJournalEvent, unsigned, j.HostID, now, seq, prevDigest)
		if err != nil {
			return fmt.Errorf("sign lifecycle event: %w", err)
		}
		ev.EvidenceEnvelope = &env
	}
	digest, err := LifecycleEventDigest(ev)
	if err != nil {
		return err
	}
	j.Events = append(j.Events, ev)
	j.LifecycleHeadSequence = seq
	j.LifecycleHeadDigest = digest
	return nil
}

// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func scrubEventForState(ev ExecutionLifecycleEvent) ExecutionLifecycleEvent {
	switch ev.State {
	case "pending", "preconditions_verified":
		ev.AfterMode = ""
		ev.BundleDigest = ""
		ev.BundleFile = ""
	case "recovery_persisted", "mutation_intent":
		ev.AfterMode = ""
	case "mutation_attempted":
		ev.AfterMode = ""
	}
	return ev
}

// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func buildLifecycleEvent(j ExecutionJournal, rec ExecutionRecord, seq uint64, prevDigest string, now time.Time, scope HostBinding) ExecutionLifecycleEvent {
	bundleFile := ""
	if rec.RollbackBundle != "" {
		bundleFile = filepathBase(rec.RollbackBundle)
	}
	return ExecutionLifecycleEvent{
		Schema:              LifecycleEventSchemaV1,
		JournalID:           j.JournalID,
		ExecutionID:         rec.ExecutionID,
		AttemptID:           rec.AttemptID,
		ActionID:            rec.ActionID,
		Sequence:            seq,
		PreviousEventDigest: prevDigest,
		PlanDigest:          j.PlanDigest,
		SnapshotDigest:      firstNonEmpty(rec.SnapshotEvidenceDigest, j.SnapshotEvidenceDigest),
		HostID:              j.HostID,
		BootID:              j.BootID,
		MountNamespace:      scope.MountNamespace,
		UserNamespace:       scope.UserNamespace,
		PIDNamespace:        scope.PIDNamespace,
		State:               rec.State,
		RecordedAt:          now.UTC(),
		TargetResource:      rec.TargetResource,
		ResourceType:        rec.ResourceType,
		Operation:           rec.Operation,
		HasDevice:           rec.HasDevice,
		Device:              rec.Device,
		HasInode:            rec.HasInode,
		Inode:               rec.Inode,
		HasMountID:          rec.HasMountID,
		MountID:             rec.MountID,
		HasFSMagic:          rec.HasFSMagic,
		FSMagic:             rec.FSMagic,
		HasUID:              rec.HasUID,
		UID:                 rec.UID,
		HasGID:              rec.HasGID,
		GID:                 rec.GID,
		BeforeMode:          rec.BeforeMode,
		AfterMode:           rec.AfterMode,
		BundleDigest:        rec.BundleDigest,
		BundleFile:          bundleFile,
		Detail:              rec.Detail,
	}
}

func latestAttemptState(j ExecutionJournal, attemptID string) string {
	if attemptID == "" {
		return ""
	}
	for i := len(j.Events) - 1; i >= 0; i-- {
		if j.Events[i].AttemptID == attemptID {
			return j.Events[i].State
		}
	}
	return ""
}

// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Only called from executor_linux.go (//go:build linux) and the Linux-only
// remediation test files -- genuinely exercised there, not production-dead
// on other platforms; this package has no executor_windows.go/executor_darwin.go
// yet (see docs/maintainer/windows-completion-ledger.md).
//
//lint:ignore U1000 only called from executor_linux.go and Linux-only tests
func filepathBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// DerivedAttemptState returns the authoritative state for an attempt from events.
func DerivedAttemptState(j ExecutionJournal, attemptID string) string {
	return latestAttemptState(j, attemptID)
}

// CheckpointFileName returns the basename for the independent lifecycle head checkpoint.
func CheckpointFileName(journalID string) string {
	id := strings.TrimSpace(journalID)
	id = strings.ReplaceAll(id, "/", "_")
	if id == "" {
		id = "unknown"
	}
	return "lifecycle-head-" + id + ".json"
}

// SuccessorAuthorization is an authenticated grant allowing a successor key to
// continue a lifecycle originally signed by OriginalKeyID.
type SuccessorAuthorization struct {
	Schema           string             `json:"schema"`
	OriginalKeyID    string             `json:"original_key_id"`
	SuccessorKeyID   string             `json:"successor_key_id"`
	JournalID        string             `json:"journal_id"`
	ExecutionID      string             `json:"execution_id,omitempty"`
	AttemptID        string             `json:"attempt_id,omitempty"`
	HostID           string             `json:"host_id"`
	BootID           string             `json:"boot_id,omitempty"`
	IssuedAt         time.Time          `json:"issued_at"`
	ExpiresAt        time.Time          `json:"expires_at,omitempty"`
	EvidenceEnvelope *evidence.Envelope `json:"evidence_envelope,omitempty"`
}

// ValidateSuccessorAuthorization loads and validates an explicit successor grant.
// General trust-store membership alone is never sufficient.
func ValidateSuccessorAuthorization(path, originalKeyID, successorKeyID string, j ExecutionJournal, scope HostBinding, trust evidence.TrustStore) error {
	_, err := loadAndValidateSuccessorAuthorization(path, originalKeyID, successorKeyID, j, scope, trust)
	return err
}

func loadAndValidateSuccessorAuthorization(path, originalKeyID, successorKeyID string, j ExecutionJournal, scope HostBinding, trust evidence.TrustStore) (SuccessorAuthorization, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return SuccessorAuthorization{}, fmt.Errorf("successor authorization path is empty")
	}
	raw, err := ReadBoundedFile(path, 1<<20)
	if err != nil {
		return SuccessorAuthorization{}, fmt.Errorf("read successor authorization: %w", err)
	}
	var auth SuccessorAuthorization
	if err := StrictDecodeJSON(raw, &auth); err != nil {
		return SuccessorAuthorization{}, fmt.Errorf("decode successor authorization: %w", err)
	}
	if err := validateSuccessorAuthorizationRecord(auth, originalKeyID, successorKeyID, j, scope, trust, time.Now().UTC()); err != nil {
		return SuccessorAuthorization{}, err
	}
	return auth, nil
}

func validateSuccessorAuthorizationRecord(auth SuccessorAuthorization, originalKeyID, successorKeyID string, j ExecutionJournal, scope HostBinding, trust evidence.TrustStore, checkAt time.Time) error {
	if auth.Schema != SuccessorAuthSchemaV1 {
		return fmt.Errorf("unsupported successor authorization schema %q", auth.Schema)
	}
	if auth.OriginalKeyID != originalKeyID {
		return fmt.Errorf("successor authorization original_key_id %q does not match journal signer %q", auth.OriginalKeyID, originalKeyID)
	}
	if auth.SuccessorKeyID != successorKeyID {
		return fmt.Errorf("successor authorization successor_key_id %q does not match active signing identity %q", auth.SuccessorKeyID, successorKeyID)
	}
	if strings.TrimSpace(auth.JournalID) == "" || auth.JournalID != j.JournalID {
		return fmt.Errorf("successor authorization journal_id missing or mismatched")
	}
	if strings.TrimSpace(auth.HostID) == "" || auth.HostID != j.HostID || (scope.HostID != "" && auth.HostID != scope.HostID) {
		return fmt.Errorf("successor authorization host_id missing or mismatched")
	}
	if strings.TrimSpace(auth.BootID) == "" || auth.BootID != j.BootID || (scope.BootID != "" && auth.BootID != scope.BootID) {
		return fmt.Errorf("successor authorization boot_id missing or mismatched")
	}
	if strings.TrimSpace(auth.ExecutionID) != "" {
		foundExec := false
		for _, r := range j.Records {
			if r.ExecutionID == auth.ExecutionID {
				foundExec = true
				break
			}
		}
		if !foundExec {
			return fmt.Errorf("successor authorization execution_id %q does not match journal", auth.ExecutionID)
		}
	}
	if strings.TrimSpace(auth.AttemptID) != "" {
		foundAttempt := false
		for _, r := range j.Records {
			if r.AttemptID == auth.AttemptID {
				foundAttempt = true
				break
			}
		}
		if !foundAttempt {
			return fmt.Errorf("successor authorization attempt_id %q does not match journal", auth.AttemptID)
		}
	}
	if checkAt.IsZero() {
		checkAt = time.Now().UTC()
	}
	if auth.IssuedAt.IsZero() || auth.IssuedAt.After(checkAt.Add(MaxClockSkew)) {
		return fmt.Errorf("successor authorization issued_at missing or unreasonably in the future")
	}
	if auth.ExpiresAt.IsZero() || !auth.ExpiresAt.After(auth.IssuedAt) {
		return fmt.Errorf("successor authorization requires valid non-zero expires_at after issued_at")
	}
	if checkAt.After(auth.ExpiresAt.UTC()) {
		return fmt.Errorf("successor authorization expired at %s", auth.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if auth.EvidenceEnvelope == nil {
		return fmt.Errorf("successor authorization missing evidence envelope")
	}
	vr := evidence.VerifyEnvelope(*auth.EvidenceEnvelope, evidence.PayloadSuccessorAuth, trust)
	if !vr.Trusted {
		return fmt.Errorf("successor authorization signature not trusted: %s", vr.Status)
	}
	// Envelope must be signed by the original key (continuity grant).
	if auth.EvidenceEnvelope.KeyID != originalKeyID {
		return fmt.Errorf("successor authorization must be signed by original key %q, got %q", originalKeyID, auth.EvidenceEnvelope.KeyID)
	}
	unsigned := auth
	unsigned.EvidenceEnvelope = nil
	var signed SuccessorAuthorization
	if err := StrictDecodeJSON(auth.EvidenceEnvelope.Payload, &signed); err != nil {
		return fmt.Errorf("successor authorization payload decode: %w", err)
	}
	if signed.EvidenceEnvelope != nil {
		return fmt.Errorf("successor authorization nested envelope rejected")
	}
	want, err := evidence.CanonicalJSON(unsigned)
	if err != nil {
		return err
	}
	got, err := evidence.CanonicalJSON(signed)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, got) {
		return fmt.Errorf("successor authorization signed payload mismatch")
	}
	return nil
}

// ClassifyLifecycleFreshness compares a journal against an independently
// persisted authoritative local lifecycle checkpoint.
// It does not claim global offline replay protection.
func ClassifyLifecycleFreshness(j ExecutionJournal, checkpoint *LifecycleCheckpoint, requireCurrent bool) (string, error) {
	if checkpoint == nil {
		if requireCurrent {
			return FreshnessUnavailable, fmt.Errorf("authoritative local lifecycle checkpoint unavailable")
		}
		return FreshnessUnavailable, nil
	}
	if checkpoint.Schema != LifecycleCheckpointSchema {
		return FreshnessUnavailable, fmt.Errorf("unsupported lifecycle checkpoint schema %q", checkpoint.Schema)
	}
	if checkpoint.JournalID != "" && j.JournalID != "" && checkpoint.JournalID != j.JournalID {
		return FreshnessSuperseded, fmt.Errorf("journal_id %q does not match authoritative checkpoint journal_id %q", j.JournalID, checkpoint.JournalID)
	}
	if j.LifecycleHeadSequence == 0 || j.LifecycleHeadDigest == "" {
		return FreshnessUnavailable, fmt.Errorf("journal missing lifecycle head for freshness comparison")
	}
	if j.LifecycleHeadSequence == checkpoint.LatestSequence &&
		strings.EqualFold(j.LifecycleHeadDigest, checkpoint.LatestEventDigest) {
		if requireCurrent {
			return FreshnessCurrentAuthoritative, nil
		}
		return FreshnessHistoricalArtifact, nil
	}
	if j.LifecycleHeadSequence < checkpoint.LatestSequence {
		// Journal is behind the authoritative local head (e.g. pre-rollback artifact).
		if requireCurrent {
			return FreshnessStale, fmt.Errorf("journal lifecycle head seq=%d is stale relative to authoritative seq=%d status=%s", j.LifecycleHeadSequence, checkpoint.LatestSequence, checkpoint.LifecycleStatus)
		}
		return FreshnessHistoricalArtifact, nil
	}
	if j.LifecycleHeadSequence > checkpoint.LatestSequence {
		return FreshnessSuperseded, fmt.Errorf("journal lifecycle head seq=%d exceeds authoritative checkpoint seq=%d", j.LifecycleHeadSequence, checkpoint.LatestSequence)
	}
	// Same sequence, different digest — conflict / superseded.
	return FreshnessSuperseded, fmt.Errorf("journal lifecycle head digest disagrees with authoritative checkpoint at seq=%d", checkpoint.LatestSequence)
}
