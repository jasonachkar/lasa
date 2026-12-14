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

const LifecycleEventSchemaV1 = "lasa.remediation-lifecycle-event/v1"

// ExecutionLifecycleEvent is an immutable authenticated transition record.
// Current per-attempt state is derived from the validated event history;
// mutable ExecutionRecord summaries must match the latest event for that attempt.
type ExecutionLifecycleEvent struct {
	Schema              string             `json:"schema"`
	JournalID           string             `json:"journal_id"`
	ExecutionID         string             `json:"execution_id"`
	AttemptID           string             `json:"attempt_id"`
	ActionID            string             `json:"action_id"`
	Sequence            uint64             `json:"sequence"`
	PreviousEventDigest string             `json:"previous_event_digest,omitempty"`
	PlanDigest          string             `json:"plan_digest"`
	SnapshotDigest      string             `json:"snapshot_evidence_digest,omitempty"`
	HostID              string             `json:"host_id"`
	BootID              string             `json:"boot_id,omitempty"`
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
	Detail              string             `json:"detail,omitempty"`
	EvidenceEnvelope    *evidence.Envelope `json:"evidence_envelope,omitempty"`
}

// legalTransitions enumerates permitted lifecycle state transitions for a
// single execution attempt. Empty from-state "" is only valid for the first
// event of an attempt.
var legalTransitions = map[string]map[string]struct{}{
	"": {
		"pending":                     {},
		"preconditions_verified":      {},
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

// CanonicalLifecycleEventBody returns the deterministic JSON of an event with
// its evidence envelope stripped (signatures never nest inside signed bodies).
func CanonicalLifecycleEventBody(ev ExecutionLifecycleEvent) ([]byte, error) {
	body := ev
	body.EvidenceEnvelope = nil
	return evidence.CanonicalJSON(body)
}

// LifecycleEventDigest returns the SHA-256 hex digest of the unsigned event body.
func LifecycleEventDigest(ev ExecutionLifecycleEvent) (string, error) {
	raw, err := CanonicalLifecycleEventBody(ev)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateLifecycleHistory checks sequence monotonicity, previous-digest binding,
// legal transitions per attempt, and derived record consistency when records exist.
func ValidateLifecycleHistory(j ExecutionJournal) error {
	if len(j.Events) == 0 {
		return nil
	}
	journalID := strings.TrimSpace(j.JournalID)
	if journalID == "" {
		return fmt.Errorf("journal with lifecycle events is missing journal_id")
	}
	var prevDigest string
	var prevSeq uint64
	attemptState := map[string]string{}
	seenAttemptTerminal := map[string]bool{}

	for i, ev := range j.Events {
		if ev.Schema != LifecycleEventSchemaV1 {
			return fmt.Errorf("lifecycle event[%d] unsupported schema %q", i, ev.Schema)
		}
		if strings.TrimSpace(ev.JournalID) != journalID {
			return fmt.Errorf("lifecycle event[%d] journal_id mismatch", i)
		}
		if strings.TrimSpace(ev.ExecutionID) == "" || strings.TrimSpace(ev.AttemptID) == "" || strings.TrimSpace(ev.ActionID) == "" {
			return fmt.Errorf("lifecycle event[%d] missing execution/attempt/action identity", i)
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
		}
		attemptKey := ev.AttemptID
		if seenAttemptTerminal[attemptKey] {
			return fmt.Errorf("lifecycle event[%d] reuses completed attempt %q", i, attemptKey)
		}
		from := attemptState[attemptKey]
		if err := ValidateLifecycleTransition(from, ev.State); err != nil {
			return fmt.Errorf("lifecycle event[%d]: %w", i, err)
		}
		if j.PlanDigest != "" && ev.PlanDigest != "" && ev.PlanDigest != j.PlanDigest {
			return fmt.Errorf("lifecycle event[%d] plan_digest mismatch", i)
		}
		if j.HostID != "" && ev.HostID != "" && ev.HostID != j.HostID {
			return fmt.Errorf("lifecycle event[%d] host_id mismatch", i)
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
	}

	if j.LifecycleHeadSequence != 0 && j.LifecycleHeadSequence != prevSeq {
		return fmt.Errorf("lifecycle head sequence %d does not match last event sequence %d", j.LifecycleHeadSequence, prevSeq)
	}
	if strings.TrimSpace(j.LifecycleHeadDigest) != "" && !strings.EqualFold(j.LifecycleHeadDigest, prevDigest) {
		return fmt.Errorf("lifecycle head digest mismatch")
	}

	// Derived records must not contradict the latest event for matching attempts.
	for _, rec := range j.Records {
		aid := strings.TrimSpace(rec.AttemptID)
		if aid == "" {
			aid = strings.TrimSpace(rec.ExecutionID)
		}
		if aid == "" {
			continue
		}
		latest, ok := attemptState[aid]
		if !ok {
			continue
		}
		if rec.State != "" && rec.State != latest {
			return fmt.Errorf("derived record state %q for attempt %q disagrees with lifecycle head state %q", rec.State, aid, latest)
		}
	}
	return nil
}

func isTerminalLifecycleState(state string) bool {
	// Terminal means no further transitions are permitted for the attempt.
	// mutation_verified is NOT terminal: authorized rollback may follow.
	switch state {
	case "mutation_failed", "mutation_never_occurred",
		"rollback_verified", "skipped_recommendation_only":
		return true
	default:
		return false
	}
}

// AuthenticateLifecycleEvents verifies each signed lifecycle event against trust
// and ensures the signed payload body matches the outer event body.
func AuthenticateLifecycleEvents(events []ExecutionLifecycleEvent, trust evidence.TrustStore) error {
	for i, ev := range events {
		if ev.EvidenceEnvelope == nil {
			return fmt.Errorf("lifecycle event[%d] missing evidence envelope", i)
		}
		env := *ev.EvidenceEnvelope
		vr := evidence.VerifyEnvelope(env, evidence.PayloadJournalEvent, trust)
		if !vr.Trusted {
			return fmt.Errorf("lifecycle event[%d] authentication failed: %s", i, vr.Status)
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

func attemptIdentity(rec ExecutionRecord) (executionID, attemptID string) {
	executionID = strings.TrimSpace(rec.ExecutionID)
	attemptID = strings.TrimSpace(rec.AttemptID)
	if attemptID == "" {
		attemptID = executionID
	}
	if attemptID == "" {
		attemptID = strings.TrimSpace(rec.ActionID)
	}
	if executionID == "" {
		executionID = attemptID
	}
	return executionID, attemptID
}

// buildLifecycleEvent constructs the next unsigned event from a record transition.
func buildLifecycleEvent(j ExecutionJournal, rec ExecutionRecord, seq uint64, prevDigest string, now time.Time) ExecutionLifecycleEvent {
	executionID, aid := attemptIdentity(rec)
	return ExecutionLifecycleEvent{
		Schema:              LifecycleEventSchemaV1,
		JournalID:           j.JournalID,
		ExecutionID:         executionID,
		AttemptID:           aid,
		ActionID:            rec.ActionID,
		Sequence:            seq,
		PreviousEventDigest: prevDigest,
		PlanDigest:          j.PlanDigest,
		SnapshotDigest:      firstNonEmpty(rec.SnapshotEvidenceDigest, j.SnapshotEvidenceDigest),
		HostID:              j.HostID,
		BootID:              j.BootID,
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
		Detail:              rec.Detail,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// appendSignedLifecycleEvent validates the transition, appends and optionally
// signs the next lifecycle event, and updates the journal head checkpoint fields.
func appendSignedLifecycleEvent(j *ExecutionJournal, rec ExecutionRecord, kp *evidence.KeyPair, now time.Time) error {
	if j == nil {
		return fmt.Errorf("journal unavailable")
	}
	if strings.TrimSpace(j.JournalID) == "" {
		return fmt.Errorf("journal_id required before appending lifecycle events")
	}
	_, aid := attemptIdentity(rec)
	if aid == "" {
		return fmt.Errorf("lifecycle event requires attempt/execution/action identity")
	}
	from := latestAttemptState(*j, aid)
	if from == rec.State {
		return nil // already recorded
	}
	path, err := lifecyclePath(from, rec.State)
	if err != nil {
		return err
	}
	for _, state := range path {
		step := rec
		step.State = state
		if step.AttemptID == "" {
			step.AttemptID = aid
		}
		if step.ExecutionID == "" {
			step.ExecutionID = aid
		}
		if err := appendOneLifecycleEvent(j, step, kp, now); err != nil {
			return err
		}
	}
	return nil
}

func appendOneLifecycleEvent(j *ExecutionJournal, rec ExecutionRecord, kp *evidence.KeyPair, now time.Time) error {
	_, aid := attemptIdentity(rec)
	from := latestAttemptState(*j, aid)
	if err := ValidateLifecycleTransition(from, rec.State); err != nil {
		return err
	}
	seq := uint64(len(j.Events) + 1)
	prevDigest := ""
	if len(j.Events) > 0 {
		d, err := LifecycleEventDigest(j.Events[len(j.Events)-1])
		if err != nil {
			return err
		}
		prevDigest = d
	}
	ev := buildLifecycleEvent(*j, rec, seq, prevDigest, now)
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

// lifecyclePath returns the ordered intermediate+final states from→to along a
// shortest legal transition path (exclusive of from, inclusive of to).
func lifecyclePath(from, to string) ([]string, error) {
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	if from == to {
		return nil, nil
	}
	if err := ValidateLifecycleTransition(from, to); err == nil {
		return []string{to}, nil
	}
	type node struct {
		state string
		path  []string
	}
	q := []node{{state: from, path: nil}}
	seen := map[string]bool{from: true}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		for next := range legalTransitions[cur.state] {
			if seen[next] {
				continue
			}
			nextPath := append(append([]string{}, cur.path...), next)
			if next == to {
				return nextPath, nil
			}
			seen[next] = true
			q = append(q, node{state: next, path: nextPath})
		}
	}
	return nil, fmt.Errorf("no legal lifecycle path from %q to %q", from, to)
}
