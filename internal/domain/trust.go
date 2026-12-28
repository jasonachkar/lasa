package domain

import "time"

// EvidenceSource distinguishes authentication methods from reported origin.
// These fields describe evidence. A verifier outside the serialized record
// must establish authenticity and the caller's authorization.
type EvidenceSource string

const (
	SourceLocal        EvidenceSource = "local_authenticated_collector"
	SourceEnrolled     EvidenceSource = "enrolled_lasa_host"
	SourceIntegration  EvidenceSource = "authorized_read_only_integration"
	SourceSignedImport EvidenceSource = "verified_signed_import"
	SourceOffline      EvidenceSource = "unverified_offline_import"
	SourcePassive      EvidenceSource = "passive_local_observation"
	SourceAssertion    EvidenceSource = "user_assertion"
)

type VerificationStatus string

const (
	Verified    VerificationStatus = "verified"
	Unverified  VerificationStatus = "unverified"
	Conflicting VerificationStatus = "conflicting"
	Expired     VerificationStatus = "expired"
	Partial     VerificationStatus = "partial"
	Invalid     VerificationStatus = "invalid"
)

type EvidenceConfidence string

const (
	ConfidenceHigh    EvidenceConfidence = "high"
	ConfidenceLow     EvidenceConfidence = "low"
	ConfidenceUnknown EvidenceConfidence = "unknown"
)
const (
	ReasonUnauthenticated      ReasonCode = "UNAUTHENTICATED_EVIDENCE"
	ReasonScopeMismatch        ReasonCode = "EVIDENCE_SCOPE_MISMATCH"
	ReasonAuthorizationRevoked ReasonCode = "AUTHORIZATION_REVOKED"
	ReasonIntegrityInvalid     ReasonCode = "INTEGRITY_INVALID"
)

// EvidenceRecord is a bounded observation of one registered property. Exactly
// one typed value is permitted. A zero count and a false boolean are evidence,
// unlike a missing value. Arbitrary configuration text cannot be a value.
type EvidenceRecord struct {
	ID                 string             `json:"id"`
	Source             EvidenceSource     `json:"source_type"`
	CollectorID        string             `json:"collector_id"`
	AssetID            string             `json:"asset_id"`
	ResourceID         string             `json:"resource_id"`
	CollectedAt        time.Time          `json:"collected_at"`
	ExpiresAt          time.Time          `json:"expires_at"`
	Verification       VerificationStatus `json:"verification"`
	AuthorizationScope string             `json:"authorization_scope"`
	Integrity          VerificationStatus `json:"integrity"`
	Confidence         EvidenceConfidence `json:"confidence"`
	Limitations        []string           `json:"limitations,omitempty"`
	Key                string             `json:"key"`
	Boolean            *bool              `json:"boolean,omitempty"`
	Count              *uint32            `json:"count,omitempty"`
}

func (v VerificationStatus) Valid() bool {
	switch v {
	case Verified, Unverified, Conflicting, Expired, Partial, Invalid:
		return true
	}
	return false
}

func (s EvidenceSource) Valid() bool {
	switch s {
	case SourceLocal, SourceEnrolled, SourceIntegration, SourceSignedImport, SourceOffline, SourcePassive, SourceAssertion:
		return true
	}
	return false
}

// Current requires a positive collection window, a live grant and a local
// maximum age independent of an issuer's chosen expiration.
func (r EvidenceRecord) Current(now time.Time, maxAge time.Duration) bool {
	return !now.IsZero() && maxAge > 0 && !r.CollectedAt.IsZero() && !now.Before(r.CollectedAt) && now.Before(r.ExpiresAt) && now.Sub(r.CollectedAt) < maxAge
}
