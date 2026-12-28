package netsec

import (
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

const (
	DeviceEvidenceSchema  = "lasa.device.evidence/v1"
	DeviceEvidencePayload = "lasa_device_observations"
	MaxDeviceEvidence     = 256
	MaxDeviceBundleBytes  = 1 << 20
	DefaultEvidenceAge    = 72 * time.Hour
)

type DeviceGrant struct {
	AssetID     string     `json:"asset_id"`
	Class       AssetClass `json:"class"`
	ResourceID  string     `json:"resource_id"`
	CollectorID string     `json:"collector_id"`
	Scope       string     `json:"scope"`
	KeyID       string     `json:"key_id,omitempty"`
	Keys        []string   `json:"keys"`
	ValidFrom   time.Time  `json:"valid_from"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Revoked     bool       `json:"revoked,omitempty"`
}

type DeviceEvidenceBundle struct {
	Schema  string                  `json:"schema"`
	Class   AssetClass              `json:"class"`
	Records []domain.EvidenceRecord `json:"records"`
}

// A receipt exists only in memory after verification against independent
// configuration. JSON serialization cannot grant authority. Bind the exact
// typed value, provenance and expiration so later mutation invalidates it.
type deviceReceipt struct {
	class  AssetClass
	until  time.Time
	digest [32]byte
}

func recordDigest(r domain.EvidenceRecord) ([32]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9:._/@-]{0,127}$`)

var deviceSpecs = func() map[AssetClass]map[string]controlspec.DeviceControlSpec {
	out := make(map[AssetClass]map[string]controlspec.DeviceControlSpec)
	for _, s := range controlspec.NetworkDeviceControls {
		class := AssetClass(s.DeviceClass)
		if out[class] == nil {
			out[class] = make(map[string]controlspec.DeviceControlSpec)
		}
		out[class][s.EvidenceKey] = s
	}
	return out
}()

func (g DeviceGrant) validate(now time.Time) error {
	if g.Revoked || g.ValidFrom.IsZero() || now.Before(g.ValidFrom) || !now.Before(g.ExpiresAt) {
		return errors.New("device grant unavailable, revoked or expired")
	}
	if !validID.MatchString(g.AssetID) || !validID.MatchString(g.ResourceID) || !validID.MatchString(g.CollectorID) || !validID.MatchString(g.Scope) || len(g.Keys) == 0 || len(g.Keys) > MaxDeviceEvidence {
		return errors.New("invalid device authorization scope")
	}
	seen := map[string]bool{}
	for _, key := range g.Keys {
		if _, ok := deviceSpecs[g.Class][key]; !ok || seen[key] {
			return errors.New("unknown or duplicate device property in authorization scope")
		}
		seen[key] = true
	}
	return nil
}

func recordShape(class AssetClass, r domain.EvidenceRecord) bool {
	spec, ok := deviceSpecs[class][r.Key]
	if !ok || !validID.MatchString(r.ID) || !validID.MatchString(r.AssetID) || !validID.MatchString(r.ResourceID) || !validID.MatchString(r.CollectorID) || !r.Source.Valid() || !r.Verification.Valid() || !r.Integrity.Valid() || len(r.Limitations) > 8 {
		return false
	}
	switch r.Confidence {
	case domain.ConfidenceUnknown, domain.ConfidenceHigh, domain.ConfidenceLow:
	default:
		return false
	}
	for _, s := range r.Limitations {
		if len(s) > 256 {
			return false
		}
	}
	switch spec.Eval {
	case controlspec.EvalBool:
		return r.Boolean != nil && r.Count == nil
	case controlspec.EvalEq:
		return spec.Want == "0" && r.Count != nil && r.Boolean == nil
	default:
		return false
	}
}

// VerifyDeviceEvidence authenticates an explicitly scoped offline bundle. The
// signer is selected from a local grant, never from a key carried by the file.
// This does not authorize a network connection, enrollment or a different asset.
func VerifyDeviceEvidence(raw []byte, grant DeviceGrant, trust evidence.TrustStore, now time.Time) (Asset, error) {
	if err := grant.validate(now); err != nil {
		return Asset{}, err
	}
	if len(raw) == 0 || len(raw) > MaxDeviceBundleBytes {
		return Asset{}, errors.New("invalid signed device evidence size")
	}
	var envelope evidence.Envelope
	if err := jsonv2.Unmarshal(raw, &envelope, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Asset{}, errors.New("invalid signed device evidence envelope")
	}
	if grant.KeyID == "" || envelope.KeyID != grant.KeyID || envelope.HostID != grant.AssetID || envelope.SignedAt.Before(grant.ValidFrom) || envelope.SignedAt.After(now) || envelope.Sequence == 0 {
		return Asset{}, errors.New("device signer, identity or time is outside the authorized grant")
	}
	if err := verifyNetworkSigner(envelope, DeviceEvidencePayload, trust); err != nil {
		return Asset{}, err
	}
	var b DeviceEvidenceBundle
	if err := jsonv2.Unmarshal(envelope.Payload, &b, jsonv2.RejectUnknownMembers(true)); err != nil || b.Schema != DeviceEvidenceSchema || b.Class != grant.Class {
		return Asset{}, errors.New("unsupported device evidence contract or class")
	}
	return acceptRecords(grant, b.Records, domain.SourceSignedImport, envelope.SignedAt, now)
}

func verifyNetworkSigner(env evidence.Envelope, payload string, trust evidence.TrustStore) error {
	if vr := evidence.VerifyEnvelope(env, payload, trust); !vr.Trusted {
		return fmt.Errorf("network evidence verification failed (%s)", vr.Status)
	}
	rec, _ := evidence.LookupTrustedKey(trust, env.KeyID)
	if rec.CreatedAt.IsZero() || env.SignedAt.Before(rec.CreatedAt) {
		return errors.New("network signature requires a valid signer creation time")
	}
	return nil
}

// Only authenticating providers within this package can issue receipts.
func acceptRecords(grant DeviceGrant, records []domain.EvidenceRecord, source domain.EvidenceSource, collectedBy, now time.Time) (Asset, error) {
	if err := grant.validate(now); err != nil {
		return Asset{}, err
	}
	if len(records) == 0 || len(records) > MaxDeviceEvidence {
		return Asset{}, errors.New("empty or oversized device evidence")
	}
	if source != domain.SourceSignedImport && source != domain.SourceIntegration && source != domain.SourceEnrolled && source != domain.SourceLocal {
		return Asset{}, errors.New("source cannot attest controls")
	}
	a := Asset{AssessmentCapable: true, ID: grant.AssetID, Class: grant.Class, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, EvidenceSource: string(source), receipts: make(map[string]deviceReceipt)}
	for _, r := range records {
		if !recordShape(a.Class, r) || r.Source != source || r.Confidence != domain.ConfidenceHigh || r.Verification != domain.Verified || r.Integrity != domain.Verified || len(r.Limitations) > 0 {
			return Asset{}, errors.New("malformed or incomplete device observation")
		}
		if r.AssetID != grant.AssetID || r.ResourceID != grant.ResourceID || r.AuthorizationScope != grant.Scope || r.CollectorID != grant.CollectorID || !slices.Contains(grant.Keys, r.Key) {
			return Asset{}, errors.New("device observation is outside the authorized scope")
		}
		if !r.Current(now, DefaultEvidenceAge) || r.CollectedAt.Before(grant.ValidFrom) || r.CollectedAt.After(collectedBy) || r.ExpiresAt.After(grant.ExpiresAt) {
			return Asset{}, errors.New("device collection or expiration is outside the authorized window")
		}
		if _, ok := a.receipts[r.ID]; ok {
			return Asset{}, errors.New("duplicate device evidence ID")
		}
		digest, err := recordDigest(r)
		if err != nil {
			return Asset{}, errors.New("invalid evidence encoding")
		}
		a.receipts[r.ID] = deviceReceipt{class: a.Class, until: grant.ExpiresAt, digest: digest}
		a.Evidence = append(a.Evidence, r)
		if r.CollectedAt.After(a.LastAssessed) {
			a.LastAssessed = r.CollectedAt
		}
	}
	a.LastObserved = a.LastAssessed
	return a, nil
}

func (a Asset) recordProblem(r domain.EvidenceRecord, now time.Time) domain.ReasonCode {
	if a.Enrollment == EnrollmentRevoked {
		return domain.ReasonAuthorizationRevoked
	}
	if len(a.Conflicts) > 0 || r.Verification == domain.Conflicting || r.Integrity == domain.Conflicting {
		return domain.ReasonConflictingEvidence
	}
	if !recordShape(a.Class, r) {
		return domain.ReasonParseError
	}
	if r.AssetID != a.ID {
		return domain.ReasonScopeMismatch
	}
	if a.Stale || !r.Current(now, DefaultEvidenceAge) || r.Verification == domain.Expired {
		return domain.ReasonStaleEvidence
	}
	if r.Verification == domain.Partial || len(r.Limitations) > 0 {
		return domain.ReasonIncomplete
	}
	proof, ok := a.receipts[r.ID]
	if !ok || proof.class != a.Class || !now.Before(proof.until) || r.Verification != domain.Verified || r.Integrity != domain.Verified {
		return domain.ReasonUnauthenticated
	}
	digest, err := recordDigest(r)
	if err != nil || proof.digest != digest {
		return domain.ReasonIntegrityInvalid
	}
	return domain.ReasonOK
}

// DeviceProperty returns the canonical measurement accepted for this class.
func DeviceProperty(class AssetClass, key string) (controlspec.DeviceControlSpec, bool) {
	spec, ok := deviceSpecs[class][key]
	return spec, ok
}
