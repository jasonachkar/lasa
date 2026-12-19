package remediation

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

func verifySnapshotEvidenceManifest(snap *domain.Snapshot, expectedDigest string, trust evidence.TrustStore) error {
	if snap == nil || snap.EvidenceManifest == nil {
		return fmt.Errorf("snapshot evidence manifest unavailable")
	}
	dm := snap.EvidenceManifest
	var env evidence.Envelope
	if len(dm.EvidenceEnvelope) == 0 {
		return fmt.Errorf("snapshot evidence manifest missing envelope")
	}
	if err := StrictDecodeJSON(dm.EvidenceEnvelope, &env); err != nil {
		return fmt.Errorf("decode snapshot evidence envelope: %w", err)
	}
	manifest := evidence.SnapshotEvidenceManifest{
		Schema:                dm.Schema,
		EvidenceDigest:        dm.EvidenceDigest,
		EvidenceDigestSchema:  dm.EvidenceDigestSchema,
		ScanID:                dm.ScanID,
		HostID:                dm.HostID,
		BootID:                dm.BootID,
		PolicyFingerprint:     dm.PolicyFingerprint,
		PolicyFingerprintVers: dm.PolicyFingerprintVers,
		CollectionOrigin:      dm.CollectionOrigin,
		SignedAt:              dm.SignedAt,
		EvidenceEnvelope:      &env,
	}
	if _, err := evidence.VerifySnapshotManifest(manifest, trust); err != nil {
		return err
	}
	if dm.EvidenceDigestSchema != SnapshotEvidenceDigestVersion {
		return fmt.Errorf("snapshot manifest evidence_digest_schema %q unsupported (expected %s)", dm.EvidenceDigestSchema, SnapshotEvidenceDigestVersion)
	}
	if expectedDigest != "" && !strings.EqualFold(dm.EvidenceDigest, expectedDigest) {
		return fmt.Errorf("snapshot manifest evidence_digest does not match plan binding")
	}
	got, err := ComputeSnapshotEvidenceDigest(snap)
	if err != nil {
		return fmt.Errorf("recompute snapshot evidence digest: %w", err)
	}
	if !strings.EqualFold(got, dm.EvidenceDigest) {
		return fmt.Errorf("snapshot contents do not match signed evidence digest (modified report)")
	}
	if strings.TrimSpace(dm.ScanID) == "" || dm.ScanID != snap.ScanID {
		return fmt.Errorf("snapshot manifest scan_id missing or mismatched")
	}
	if strings.TrimSpace(dm.HostID) == "" || dm.HostID != snap.Host.ID || env.HostID != dm.HostID {
		return fmt.Errorf("snapshot manifest host_id missing or mismatched")
	}
	if snap.Host.BootID != "" && dm.BootID != "" && dm.BootID != snap.Host.BootID {
		return fmt.Errorf("snapshot manifest boot_id mismatch")
	}
	if snap.Assessment != nil && snap.Assessment.PolicyFingerprint != "" && dm.PolicyFingerprint != "" && !strings.EqualFold(dm.PolicyFingerprint, snap.Assessment.PolicyFingerprint) {
		return fmt.Errorf("snapshot manifest policy_fingerprint mismatch")
	}
	return nil
}
