package windows

import "errors"

// ErrAPIUnavailable indicates that a native Windows security API is unavailable
// or unsupported in the current runtime environment (for example, non-Windows
// hosts, missing DLL export, or disabled WMI/COM subsystem).
var (
	ErrAPIUnavailable = errors.New("windows platform: native API unavailable")
	ErrAccessDenied   = errors.New("windows platform: access denied")
)

// SignatureStatus reports the offline Authenticode/catalog verification outcome
// for a single file. Revocation checks are intentionally NOT performed online
// during ordinary offline scanning.
type SignatureStatus struct {
	Path                   string `json:"path"`
	Signed                 bool   `json:"signed"`
	CatalogSigned          bool   `json:"catalog_signed,omitempty"`
	EmbeddedSigned         bool   `json:"embedded_signed,omitempty"`
	CryptographicValid     bool   `json:"cryptographic_valid,omitempty"`
	SignerTrusted          bool   `json:"signer_trusted,omitempty"`
	TimestampChecked       bool   `json:"timestamp_checked"`
	TimestampValid         bool   `json:"timestamp_valid,omitempty"`
	RevocationChecked      bool   `json:"revocation_checked"` // Always false in offline mode.
	IncompleteVerification bool   `json:"incomplete_verification,omitempty"`
	StatusCode             uint32 `json:"status_code,omitempty"`
	VerificationMethod     string `json:"verification_method"` // winverifytrust_embedded, winverifytrust_catalog, none
	Detail                 string `json:"detail,omitempty"`
}

// OfflineTrustEstablished reports whether offline Authenticode evidence is
// complete enough to treat a file as signed. Signature presence alone is
// insufficient: cryptographic validity, signer trust, and either embedded or
// catalog signing must be independently recorded. Revocation and timestamp
// status remain separately reported and are never inferred.
func (s SignatureStatus) OfflineTrustEstablished() bool {
	if s.IncompleteVerification || !s.Signed {
		return false
	}
	if !s.CryptographicValid || !s.SignerTrusted {
		return false
	}
	return s.EmbeddedSigned || s.CatalogSigned
}

// LocalGroupMember captures non-sensitive metadata about a member of a local
// privileged Windows group (such as Administrators).
type LocalGroupMember struct {
	SID      string `json:"sid"`
	Domain   string `json:"domain,omitempty"`
	Name     string `json:"name,omitempty"`
	Resolved bool   `json:"resolved"`
	SIDUse   uint32 `json:"sid_use,omitempty"`
}

// BitLockerVolumeStatus captures non-sensitive local BitLocker protection state
// for a volume. Recovery passwords and keys are NEVER queried or stored.
type BitLockerVolumeStatus struct {
	DriveLetter          string `json:"drive_letter"`
	IsOSVolume           bool   `json:"is_os_volume"`
	ProtectionStatus     uint32 `json:"protection_status"` // 0=Off, 1=On, 2=Unknown
	HasTPMProtector      bool   `json:"has_tpm_protector"`
	TPMProtectorObserved bool   `json:"tpm_protector_observed,omitempty"`
	EncryptionMethod     uint32 `json:"encryption_method,omitempty"`
}

// WMISubscriptionSummary summarizes permanent WMI event subscriptions in
// root\subscription without exporting command lines or script payloads.
type WMISubscriptionSummary struct {
	FilterCount   int  `json:"filter_count"`
	ConsumerCount int  `json:"consumer_count"`
	BindingCount  int  `json:"binding_count"`
	Truncated     bool `json:"truncated,omitempty"`
}

// ExtendedNativeProvider is implemented by NativeProvider on Windows (and by
// test doubles) to expose read-only native Win32 security verification APIs
// without spawning subprocesses or performing network access.
type ExtendedNativeProvider interface {
	VerifyFileSignature(path string) (SignatureStatus, error)
	CountLogClearEvents(maxEvents int) (securityCleared int, systemCleared int, err error)
	ListLocalGroupMembers(groupName string) ([]LocalGroupMember, error)
	QueryBitLockerVolumes() ([]BitLockerVolumeStatus, error)
	QueryWMISubscriptions() (WMISubscriptionSummary, error)
}
