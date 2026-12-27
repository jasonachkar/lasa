package fleet

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/deviceprovider"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/remediation"
)

// BindIdentity records the enrolled host's Ed25519 public key. A stored
// credential fingerprint is not treated as proof of device authenticity.
func (st *State) BindIdentity(assetID string, rec evidence.PublicKeyRecord) error {
	dev := st.device(assetID)
	if dev == nil {
		return fmt.Errorf("device %q not enrolled", assetID)
	}
	if dev.Status != "enrolled" {
		return fmt.Errorf("cannot bind identity for revoked device %q", assetID)
	}
	if !hostClass(dev.Class) {
		return fmt.Errorf("only an enrolled host may register a report signing identity")
	}
	if rec.Revoked || !rec.RevokedAt.IsZero() {
		return fmt.Errorf("revoked identity key rejected")
	}
	if rec.Algorithm != "" && rec.Algorithm != evidence.AlgEd25519 {
		return fmt.Errorf("unsupported identity algorithm")
	}
	pub, err := hex.DecodeString(strings.TrimSpace(rec.PublicKey))
	if err != nil || len(pub) != 32 {
		return fmt.Errorf("identity public key is invalid")
	}
	wantID := evidence.FingerprintPublicKey(pub)
	if rec.KeyID != "" && rec.KeyID != wantID {
		return fmt.Errorf("identity key_id does not match public key")
	}
	for _, other := range st.Devices {
		if other.AssetID != assetID && other.IdentityKeyID == wantID {
			return fmt.Errorf("signing key already belongs to another enrollment")
		}
	}
	dev.IdentityKeyID = wantID
	dev.IdentityPublicKey = hex.EncodeToString(pub)
	return nil
}

// BindIntegration records an authorized read-only provider configuration.
// Secrets are never stored; only environment variable names are retained.
func (st *State) BindIntegration(assetID, providerID, origin, credentialEnv, usernameEnv, importPath string, cidrs []string) error {
	return st.BindProvider(assetID, providerID, deviceprovider.Target{Origin: origin, CredentialEnv: credentialEnv, UsernameEnv: usernameEnv, ImportPath: importPath, AllowedCIDRs: cidrs})
}

// BindProvider validates all operation and credential references before making
// a binding visible. The enrolled identity and authorization take precedence
// over caller data. Resolver, trust root and loopback overrides cannot persist.
func (st *State) BindProvider(assetID, id string, config deviceprovider.Target) error {
	dev := st.device(assetID)
	if dev == nil || dev.Status != "enrolled" || dev.ExpiresAt.IsZero() {
		return fmt.Errorf("an active, expiring enrollment is required")
	}
	candidate := *dev
	candidate.ProviderID = id
	candidate.Origin = config.Origin
	candidate.CredentialEnv = config.CredentialEnv
	candidate.UsernameEnv = config.UsernameEnv
	candidate.PrivacyEnv = config.PrivacyEnv
	candidate.SiteID = config.SiteID
	candidate.ImportPath = config.ImportPath
	candidate.AllowedCIDRs = append([]string(nil), config.AllowedCIDRs...)
	if err := deviceprovider.ValidateBinding(id, candidate.Target()); err != nil {
		return err
	}
	*dev = candidate
	return nil
}

func (d EnrolledDevice) Target() deviceprovider.Target {
	return deviceprovider.Target{
		AssetID: d.AssetID, Class: d.Class, Scope: d.Scope, Origin: d.Origin, AllowedCIDRs: append([]string(nil), d.AllowedCIDRs...),
		CredentialEnv: d.CredentialEnv, UsernameEnv: d.UsernameEnv, PrivacyEnv: d.PrivacyEnv, SiteID: d.SiteID, ImportPath: d.ImportPath,
		Authorized: d.Status == "enrolled" && d.RevokedAt.IsZero(), ExpiresAt: d.ExpiresAt,
	}
}

func hostClass(class netsec.AssetClass) bool {
	switch class {
	case netsec.AssetLinuxWorkstation, netsec.AssetLinuxServer, netsec.AssetWindowsWorkstation, netsec.AssetWindowsServer, netsec.AssetMacOSWorkstation:
		return true
	default:
		return false
	}
}

func (dev *EnrolledDevice) trustStore() evidence.TrustStore {
	return evidence.TrustStore{
		Schema: "lasa.evidence-trust-store/v1",
		Keys: []evidence.PublicKeyRecord{{
			Schema:    "lasa.evidence-pubkey/v1",
			KeyID:     dev.IdentityKeyID,
			Algorithm: evidence.AlgEd25519,
			PublicKey: dev.IdentityPublicKey,
		}},
	}
}

func authenticateHostReport(dev *EnrolledDevice, snap domain.Snapshot) error {
	if snap.Host.ID != dev.AssetID {
		return fmt.Errorf("report host identity does not match enrolled asset")
	}
	if !dev.Class.MatchesPlatform(snap.Host.OS) {
		return fmt.Errorf("host report incompatible with enrolled device class")
	}
	if snap.EvidenceManifest == nil || snap.EvidenceManifest.EvidenceDigestSchema != remediation.FullReportDigestVersion || snap.Reassessed() {
		return fmt.Errorf("fleet intake requires a new, locally collected full-report signature")
	}
	if dev.IdentityPublicKey == "" || dev.IdentityKeyID == "" {
		return fmt.Errorf("enrolled host %q has no bound signing identity", dev.AssetID)
	}
	if err := remediation.VerifyReportManifest(&snap, "", dev.trustStore()); err != nil {
		return fmt.Errorf("host report authenticity check failed")
	}
	return nil
}

// validateIntake is called only after authentication. The reported verdict must
// agree with its signed controls. A custom coverage policy may be stricter.
func validateIntake(dev *EnrolledDevice, s domain.Snapshot, now time.Time, freshness time.Duration) error {
	if s.Started.Before(dev.EnrolledAt) || s.Completed.Before(s.Started) || s.Completed.After(now) || s.EvidenceManifest.SignedAt.After(now) || now.Sub(s.Started) >= freshness {
		return fmt.Errorf("report outside enrollment or freshness window")
	}
	if !validFleetID.MatchString(s.ScanID) || s.ScanID == dev.LastScanID || !s.Completed.After(dev.LastReportCompleted) || !s.Completed.After(dev.LastAssessedAt) {
		return fmt.Errorf("duplicate or non-monotonic assessment metadata rejected")
	}
	a := s.Assessment
	if s.Host.Architecture == "" || s.Profile == "" || s.CollectionFingerprint == "" || a == nil || a.Baseline == "" || a.PolicyFingerprint == "" || len(s.ControlResults) == 0 {
		return fmt.Errorf("report lacks assessment scope or results")
	}
	seen := make(map[string]bool, len(s.ControlResults))
	for _, r := range s.ControlResults {
		if seen[r.ID] || r.ID == "" || r.Version == "" {
			return fmt.Errorf("duplicate or unversioned control result")
		}
		seen[r.ID] = true
	}
	computed := assessment.ComputeAssessment(a.Baseline, a.AutoDetected, s.ControlResults)
	if computed.TotalControls != a.TotalControls || computed.Passed != a.Passed || computed.Failed != a.Failed || computed.Errors != a.Errors || computed.Unknown != a.Unknown || computed.NotApplicable != a.NotApplicable || computed.NotAssessed != a.NotAssessed || computed.MandatoryControls != a.MandatoryControls || computed.MandatoryFailed != a.MandatoryFailed || computed.MandatoryUnknown != a.MandatoryUnknown || computed.MandatoryErrors != a.MandatoryErrors {
		return fmt.Errorf("assessment counts inconsistent with control results")
	}
	if computed.Verdict != a.Verdict && !(a.Verdict == domain.VerdictInconclusive && computed.Verdict == domain.VerdictPass) {
		return fmt.Errorf("assessment verdict inconsistent with mandatory controls")
	}
	if a.Verdict == domain.VerdictPass && !s.Complete {
		return fmt.Errorf("incomplete report cannot establish fresh fleet assurance")
	}
	return nil
}
