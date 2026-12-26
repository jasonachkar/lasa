package fleet

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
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
	if rec.Revoked {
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
	dev.IdentityKeyID = wantID
	dev.IdentityPublicKey = hex.EncodeToString(pub)
	return nil
}

// BindIntegration records an authorized read-only provider configuration.
// Secrets are never stored; only environment variable names are retained.
func (st *State) BindIntegration(assetID, providerID, origin, credentialEnv, usernameEnv, importPath string, cidrs []string) error {
	dev := st.device(assetID)
	if dev == nil {
		return fmt.Errorf("device %q not enrolled", assetID)
	}
	if dev.Status != "enrolled" {
		return fmt.Errorf("cannot bind integration for revoked device %q", assetID)
	}
	dev.ProviderID = strings.TrimSpace(providerID)
	dev.Origin = strings.TrimSpace(origin)
	dev.CredentialEnv = strings.TrimSpace(credentialEnv)
	dev.UsernameEnv = strings.TrimSpace(usernameEnv)
	dev.ImportPath = strings.TrimSpace(importPath)
	dev.AllowedCIDRs = append([]string(nil), cidrs...)
	return nil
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
	if !hostClass(dev.Class) || !matchesPlatform(dev.Class, snap.Host.OS) {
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

func matchesPlatform(class netsec.AssetClass, os string) bool {
	switch class {
	case netsec.AssetLinuxServer, netsec.AssetLinuxWorkstation:
		return os == "linux"
	case netsec.AssetWindowsServer, netsec.AssetWindowsWorkstation:
		return os == "windows"
	case netsec.AssetMacOSWorkstation:
		return os == "darwin"
	}
	return false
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
