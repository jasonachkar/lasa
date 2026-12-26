// Package fleet implements explicit, opt-in enrollment, revocation, freshness,
// drift tracking, and bounded local state management for authorized Mode C fleet
// assessment. Discovered neighbors are NEVER automatically enrolled or contacted.
package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

const (
	StateSchema       = "lasa.fleet.state/v1"
	MaxEnrolledAssets = 5000
	MaxQueueEntries   = 1000
)

// EnrolledDevice records one explicitly authorized device or read-only API source.
// Plaintext auth tokens/credentials are NEVER stored — only a SHA-256 fingerprint.
type EnrolledDevice struct {
	AssetID         string            `json:"asset_id"`
	Class           netsec.AssetClass `json:"class"`
	Scope           string            `json:"scope"`
	AuthFingerprint string            `json:"auth_fingerprint"`
	Status          string            `json:"status"` // enrolled, revoked
	EnrolledAt      time.Time         `json:"enrolled_at"`
	ExpiresAt       time.Time         `json:"expires_at,omitempty"`
	RevokedAt       time.Time         `json:"revoked_at,omitempty"`
	ScheduleEvery   string            `json:"schedule_every,omitempty"` // e.g. 24h
	LastAssessedAt  time.Time         `json:"last_assessed_at,omitempty"`
	LastVerdict     string            `json:"last_verdict,omitempty"`
	IntegrationOK   bool              `json:"integration_ok"`
	HealthNote      string            `json:"health_note,omitempty"`
}

// DriftEvent captures a posture or enrollment transition across scheduled assessments.
type DriftEvent struct {
	At      time.Time `json:"at"`
	AssetID string    `json:"asset_id"`
	Kind    string    `json:"kind"` // enrolled, revoked, verdict_changed, stale
	Detail  string    `json:"detail"`
}

// State holds the bounded, strictly private (0600) local fleet registry.
type State struct {
	Schema            string           `json:"schema"`
	OrganizationScope string           `json:"organization_scope,omitempty"`
	SyncEnabled       bool             `json:"sync_enabled"`
	Devices           []EnrolledDevice `json:"devices"`
	Drift             []DriftEvent     `json:"drift,omitempty"`
	UpdatedAt         time.Time        `json:"updated_at"`
}

// FingerprintCredential hashes a caller-supplied enrollment token solely for
// non-reversible identity verification (never stores plaintext).
func FingerprintCredential(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Load reads a fleet registry from disk, returning an empty initialized State if absent.
func Load(path string) (State, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- explicitly configured fleet state path
	if err != nil {
		if os.IsNotExist(err) {
			return State{Schema: StateSchema, UpdatedAt: time.Now().UTC()}, nil
		}
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("invalid fleet state: %w", err)
	}
	if st.Schema != StateSchema {
		return State{}, fmt.Errorf("unexpected fleet state schema %q", st.Schema)
	}
	return st, nil
}

// Save atomically persists the fleet state with strict 0700 dir and 0600 file perms.
func Save(path string, st State) error {
	if len(st.Devices) > MaxEnrolledAssets {
		return fmt.Errorf("enrolled device budget exceeded (%d)", MaxEnrolledAssets)
	}
	if len(st.Drift) > MaxQueueEntries {
		st.Drift = st.Drift[len(st.Drift)-MaxQueueEntries:]
	}
	st.Schema = StateSchema
	st.UpdatedAt = time.Now().UTC()
	sort.Slice(st.Devices, func(i, j int) bool { return st.Devices[i].AssetID < st.Devices[j].AssetID })
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Enroll adds or updates an explicitly authorized device. Rejects empty scope or token.
func (st *State) Enroll(assetID string, class netsec.AssetClass, scope, authToken, scheduleEvery string, ttl time.Duration, now time.Time) error {
	assetID = strings.TrimSpace(assetID)
	scope = strings.TrimSpace(scope)
	if assetID == "" || scope == "" || strings.TrimSpace(authToken) == "" {
		return fmt.Errorf("enrollment requires non-empty asset_id, explicit scope, and auth token")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dev := EnrolledDevice{
		AssetID:         assetID,
		Class:           class,
		Scope:           scope,
		AuthFingerprint: FingerprintCredential(authToken),
		Status:          "enrolled",
		EnrolledAt:      now,
		ScheduleEvery:   scheduleEvery,
		IntegrationOK:   true,
	}
	if ttl > 0 {
		dev.ExpiresAt = now.Add(ttl)
	}
	for i := range st.Devices {
		if st.Devices[i].AssetID == assetID {
			st.Devices[i] = dev
			st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "enrolled", Detail: "re-enrolled under explicit scope " + scope})
			return nil
		}
	}
	if len(st.Devices) >= MaxEnrolledAssets {
		return fmt.Errorf("fleet enrollment limit (%d) reached", MaxEnrolledAssets)
	}
	st.Devices = append(st.Devices, dev)
	st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "enrolled", Detail: "enrolled under explicit scope " + scope})
	return nil
}

// Revoke immediately revokes an enrolled device and records a drift event.
func (st *State) Revoke(assetID string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for i := range st.Devices {
		if st.Devices[i].AssetID == assetID {
			st.Devices[i].Status = "revoked"
			st.Devices[i].RevokedAt = now
			st.Devices[i].IntegrationOK = false
			st.Devices[i].HealthNote = "revoked by administrator"
			st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "revoked", Detail: "device revoked"})
			return nil
		}
	}
	return fmt.Errorf("device %q not enrolled", assetID)
}

// RecordAssessment updates verdict/freshness for an enrolled non-revoked device and detects drift.
func (st *State) RecordAssessment(assetID, verdict string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	for i := range st.Devices {
		d := &st.Devices[i]
		if d.AssetID != assetID {
			continue
		}
		if d.Status == "revoked" {
			return fmt.Errorf("cannot accept assessment for revoked device %q", assetID)
		}
		if !d.ExpiresAt.IsZero() && at.After(d.ExpiresAt) {
			d.IntegrationOK = false
			d.HealthNote = "enrollment credential expired"
			return fmt.Errorf("enrollment credential expired for %q", assetID)
		}
		if d.LastVerdict != "" && d.LastVerdict != verdict {
			st.Drift = append(st.Drift, DriftEvent{
				At:      at,
				AssetID: assetID,
				Kind:    "verdict_changed",
				Detail:  d.LastVerdict + " -> " + verdict,
			})
		}
		d.LastVerdict = verdict
		d.LastAssessedAt = at
		d.IntegrationOK = true
		return nil
	}
	return fmt.Errorf("device %q not enrolled", assetID)
}
