package fleet

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultHostInterval      = 24 * time.Hour
	DefaultDeviceInterval    = 24 * time.Hour
	DefaultCriticalInterval  = 6 * time.Hour
	DefaultHealthInterval    = 15 * time.Minute
	DefaultStaleAfter        = 72 * time.Hour
	DefaultHostConcurrency   = 8
	DefaultDeviceConcurrency = 4
	MaxNonceHistory          = 4096
)

// Init creates a private fleet registry with validated default settings.
func Init(ctx context.Context, path, scope string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Update(ctx, path, func(st *State) error {
		if st.initialized() {
			return fmt.Errorf("fleet registry already initialized")
		}
		if scope != "" && !validFleetID.MatchString(scope) {
			return fmt.Errorf("invalid organization scope")
		}
		st.OrganizationScope = scope
		st.Settings = defaultSettings()
		st.UpdatedAt = now
		st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: "fleet", Kind: "initialized", Detail: "fleet registry initialized"})
		return nil
	})
}

func defaultSettings() Settings {
	return Settings{
		HostInterval:         DefaultHostInterval.String(),
		DeviceInterval:       DefaultDeviceInterval.String(),
		CriticalReassess:     DefaultCriticalInterval.String(),
		HealthInterval:       DefaultHealthInterval.String(),
		StaleAfter:           DefaultStaleAfter.String(),
		MaxHostConcurrency:   DefaultHostConcurrency,
		MaxDeviceConcurrency: DefaultDeviceConcurrency,
	}
}

// IssueOneTimeCredential returns a cryptographically random enrollment secret.
// Only the fingerprint is stored.
func IssueOneTimeCredential() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// Rotate replaces an enrolled device credential fingerprint.
func (st *State) Rotate(assetID, newToken string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for i := range st.Devices {
		d := &st.Devices[i]
		if d.AssetID != assetID {
			continue
		}
		if !d.active(now) {
			return fmt.Errorf("cannot rotate credential for revoked device %q", assetID)
		}
		if strings.TrimSpace(newToken) == "" || len(newToken) > 4096 || strings.HasPrefix(strings.TrimSpace(newToken), invitationPrefix) || d.AuthFingerprint == FingerprintCredential(newToken) {
			return fmt.Errorf("rotation requires a new non-empty credential")
		}
		d.AuthFingerprint = FingerprintCredential(newToken)
		d.CredentialGeneration++
		st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "credential_rotated", Detail: "enrollment credential rotated"})
		return nil
	}
	return fmt.Errorf("device %q not enrolled", assetID)
}

// SubmitReport authenticates a host report with the enrollment credential,
// rejects replay and non-monotonic metadata, and never resolves findings solely
// because a device is unavailable.
func (st *State) SubmitReport(assetID, token, nonce, reportPath string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dev, err := st.submissionDevice(assetID, token, nonce, now)
	if err != nil {
		return err
	}
	result, err := readHostReport(dev, reportPath, now, st.freshness())
	if err != nil {
		return err
	}
	return st.acceptSubmission(dev, nonce, now, result)
}

func (st *State) submissionDevice(assetID, token, nonce string, now time.Time) (*EnrolledDevice, error) {
	dev := st.device(assetID)
	if dev == nil {
		return nil, fmt.Errorf("device %q not enrolled", assetID)
	}
	if dev.Status != "enrolled" {
		return nil, fmt.Errorf("cannot accept assessment for revoked device %q", assetID)
	}
	if !dev.active(now) {
		dev.IntegrationOK = false
		dev.HealthNote = "enrollment credential expired"
		return nil, fmt.Errorf("enrollment credential expired for %q", assetID)
	}
	if strings.TrimSpace(token) == "" || subtle.ConstantTimeCompare([]byte(FingerprintCredential(token)), []byte(dev.AuthFingerprint)) != 1 {
		return nil, fmt.Errorf("enrollment credential rejected")
	}
	if !validFleetID.MatchString(nonce) {
		return nil, fmt.Errorf("report nonce rejected: supply --nonce with a new unique value of letters, digits, '.', '_', ':' or '-'")
	}
	if st.nonceUsed(nonce) {
		return nil, fmt.Errorf("report nonce rejected: this value was already used")
	}
	return dev, nil
}

func (st *State) acceptSubmission(dev *EnrolledDevice, nonce string, now time.Time, h hostReading) error {
	if err := st.acceptHostReport(dev, h, now); err != nil {
		return err
	}
	st.completeAwaiting(dev.AssetID)
	st.UsedNonces = append(st.UsedNonces, nonce)
	if len(st.UsedNonces) > MaxNonceHistory {
		st.UsedNonces = st.UsedNonces[len(st.UsedNonces)-MaxNonceHistory:]
	}

	return nil
}

// MarkUnavailable records loss of contact without resolving findings.
func (st *State) MarkUnavailable(assetID, reason string, now time.Time) error {
	dev := st.device(assetID)
	if dev == nil {
		return fmt.Errorf("device %q not enrolled", assetID)
	}
	dev.Unavailable = true
	dev.IntegrationOK = false
	dev.HealthNote = reason
	st.Drift = append(st.Drift, DriftEvent{At: now, AssetID: assetID, Kind: "unavailable", Detail: reason})
	return nil
}

func (st *State) device(assetID string) *EnrolledDevice {
	for i := range st.Devices {
		if st.Devices[i].AssetID == assetID {
			return &st.Devices[i]
		}
	}
	return nil
}

func (st *State) nonceUsed(nonce string) bool {
	for _, n := range st.UsedNonces {
		if n == nonce {
			return true
		}
	}
	return false
}

func parseSetting(v string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// Stale applies the same exclusive expiry boundary used at intake.
func (st *State) Stale(d EnrolledDevice, now time.Time) bool {
	return d.LastAssessedAt.IsZero() || d.LastAssessedAt.After(now) || now.Sub(d.LastAssessedAt) >= st.freshness()
}

// Doctor summarizes enrollment health without contacting discovered neighbors.
func (st *State) Doctor(now time.Time) []string {
	var out []string
	if len(st.Devices) == 0 {
		out = append(out, "No enrolled devices. Discovery does not enroll neighbors.")
	}
	for _, d := range st.Devices {
		switch {
		case d.Status == "revoked":
			out = append(out, d.AssetID+": revoked")
		case d.ExpiresAt.IsZero() || !now.Before(d.ExpiresAt):
			out = append(out, d.AssetID+": enrollment credential expired")
		default:
			before := len(out)
			if d.ExpiresAt.Sub(now) < 14*24*time.Hour {
				out = append(out, d.AssetID+": enrollment credential expires soon")
			}
			if d.Unavailable {
				out = append(out, d.AssetID+": unavailable; previous findings retained")
			}
			if st.Stale(d, now) {
				out = append(out, d.AssetID+": assessment evidence stale")
			}
			if len(out) == before {
				out = append(out, d.AssetID+": healthy")
			}
		}
	}
	return out
}
