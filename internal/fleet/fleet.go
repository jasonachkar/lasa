// Package fleet implements explicit, opt-in enrollment, revocation, freshness,
// drift tracking, and bounded local state management for authorized Mode C fleet
// assessment. Discovered neighbors are NEVER automatically enrolled or contacted.
package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	AssetID              string            `json:"asset_id"`
	Class                netsec.AssetClass `json:"class"`
	Scope                string            `json:"scope"`
	AuthFingerprint      string            `json:"auth_fingerprint"`
	Status               string            `json:"status"` // enrolled, revoked
	EnrolledAt           time.Time         `json:"enrolled_at"`
	ExpiresAt            time.Time         `json:"expires_at,omitempty"`
	RevokedAt            time.Time         `json:"revoked_at,omitempty"`
	ScheduleEvery        string            `json:"schedule_every,omitempty"` // e.g. 24h
	LastAssessedAt       time.Time         `json:"last_assessed_at,omitempty"`
	LastVerdict          string            `json:"last_verdict,omitempty"`
	LastScanID           string            `json:"last_scan_id,omitempty"`
	LastReportCompleted  time.Time         `json:"last_report_completed,omitempty"`
	CredentialGeneration int               `json:"credential_generation,omitempty"`
	ReportPath           string            `json:"report_path,omitempty"`
	Unavailable          bool              `json:"unavailable,omitempty"`
	IntegrationOK        bool              `json:"integration_ok"`
	HealthNote           string            `json:"health_note,omitempty"`
	IdentityKeyID        string            `json:"identity_key_id,omitempty"`
	IdentityPublicKey    string            `json:"identity_public_key,omitempty"`
	SiteID               string            `json:"site_id,omitempty"`
	PrivacyEnv           string            `json:"privacy_env,omitempty"`
	ProviderID           string            `json:"provider_id,omitempty"`
	Origin               string            `json:"origin,omitempty"`
	AllowedCIDRs         []string          `json:"allowed_cidrs,omitempty"`
	CredentialEnv        string            `json:"credential_env,omitempty"`
	UsernameEnv          string            `json:"username_env,omitempty"`
	ImportPath           string            `json:"import_path,omitempty"`
	LastAttemptAt        time.Time         `json:"last_attempt_at,omitzero"`
	CriticalControls     []string          `json:"critical_controls,omitempty"`
	LastHealthAt         time.Time         `json:"last_health_at,omitempty"`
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
	revision          [sha256.Size]byte
	Schema            string           `json:"schema"`
	OrganizationScope string           `json:"organization_scope,omitempty"`
	SyncEnabled       bool             `json:"sync_enabled"`
	Devices           []EnrolledDevice `json:"devices"`
	Drift             []DriftEvent     `json:"drift,omitempty"`
	ScheduleCursor    int              `json:"schedule_cursor,omitempty"`
	History           []Job            `json:"history,omitempty"`
	Jobs              []Job            `json:"jobs,omitempty"`
	UsedNonces        []string         `json:"used_nonces,omitempty"`
	Settings          Settings         `json:"settings,omitempty"`
	UpdatedAt         time.Time        `json:"updated_at"`
}

// Settings are bounded fleet scheduler defaults.
type Settings struct {
	HostInterval         string `json:"host_interval,omitempty"`
	DeviceInterval       string `json:"device_interval,omitempty"`
	CriticalReassess     string `json:"critical_reassess,omitempty"`
	HealthInterval       string `json:"health_interval,omitempty"`
	StaleAfter           string `json:"stale_after,omitempty"`
	MaxHostConcurrency   int    `json:"max_host_concurrency,omitempty"`
	MaxDeviceConcurrency int    `json:"max_device_concurrency,omitempty"`
}

// Job is one persisted assessment or health task.
type Job struct {
	LeaseID    string    `json:"lease_id,omitempty"`
	LeaseUntil time.Time `json:"lease_until,omitzero"`
	ID         string    `json:"id"`
	AssetID    string    `json:"asset_id"`
	Kind       string    `json:"kind"`
	Status     string    `json:"status"`
	Attempts   int       `json:"attempts"`
	DueAt      time.Time `json:"due_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	Detail     string    `json:"detail,omitempty"`
}

// FingerprintCredential hashes a caller-supplied enrollment token solely for
// non-reversible identity verification (never stores plaintext).
func FingerprintCredential(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return "sha256:" + hex.EncodeToString(sum[:])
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
		if !at.After(d.LastAssessedAt) || at.Before(d.EnrolledAt) || verdict != "PASS" && verdict != "FAIL" && verdict != "INCONCLUSIVE" {
			return fmt.Errorf("assessment requires a supported verdict and a newer collection time")
		}
		if !at.Before(d.ExpiresAt) {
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
		d.Unavailable = false
		d.IntegrationOK = true
		return nil
	}
	return fmt.Errorf("device %q not enrolled", assetID)
}
