package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	SnapshotManifestSchemaV1     = "lasa.snapshot-evidence-manifest/v1"
	OriginLocallyCollectedSigned = "locally_collected_signed"
	OriginImportedEndorsedLater  = "imported_endorsed_later"
)

// SnapshotEvidenceManifest binds a signed attestation to a completed snapshot's
// canonical evidence digest. It does not claim a signed journal authenticates
// otherwise unsigned snapshot contents.
type SnapshotEvidenceManifest struct {
	Schema                string    `json:"schema"`
	EvidenceDigest        string    `json:"evidence_digest"`
	EvidenceDigestSchema  string    `json:"evidence_digest_schema"`
	ScanID                string    `json:"scan_id"`
	HostID                string    `json:"host_id"`
	BootID                string    `json:"boot_id,omitempty"`
	PolicyFingerprint     string    `json:"policy_fingerprint,omitempty"`
	PolicyFingerprintVers string    `json:"policy_fingerprint_version,omitempty"`
	CollectionOrigin      string    `json:"collection_origin"`
	SignedAt              time.Time `json:"signed_at"`
	EvidenceEnvelope      *Envelope `json:"evidence_envelope,omitempty"`
}

// SignSnapshotManifest creates an authenticated manifest over the supplied bindings.
func SignSnapshotManifest(kp *KeyPair, manifest SnapshotEvidenceManifest, now time.Time) (SnapshotEvidenceManifest, error) {
	if kp == nil {
		return SnapshotEvidenceManifest{}, fmt.Errorf("signing identity unavailable")
	}
	if strings.TrimSpace(manifest.EvidenceDigest) == "" {
		return SnapshotEvidenceManifest{}, fmt.Errorf("evidence_digest required")
	}
	if strings.TrimSpace(manifest.ScanID) == "" || strings.TrimSpace(manifest.HostID) == "" {
		return SnapshotEvidenceManifest{}, fmt.Errorf("scan_id and host_id required")
	}
	if manifest.Schema == "" {
		manifest.Schema = SnapshotManifestSchemaV1
	}
	if manifest.CollectionOrigin == "" {
		manifest.CollectionOrigin = OriginLocallyCollectedSigned
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	manifest.SignedAt = now.UTC()
	manifest.EvidenceEnvelope = nil
	env, err := SignPayload(kp, PayloadSnapshotManifest, manifest, manifest.HostID, now, 1, "")
	if err != nil {
		return SnapshotEvidenceManifest{}, err
	}
	manifest.EvidenceEnvelope = &env
	return manifest, nil
}

// VerifySnapshotManifest verifies the manifest against an independently trusted key set.
func VerifySnapshotManifest(manifest SnapshotEvidenceManifest, trust TrustStore) (VerifyResult, error) {
	var empty VerifyResult
	if manifest.EvidenceEnvelope == nil {
		empty.Status = SigUnsigned
		return empty, fmt.Errorf("snapshot evidence manifest is unsigned")
	}
	if manifest.Schema != SnapshotManifestSchemaV1 {
		empty.Status = SigInvalid
		return empty, fmt.Errorf("unsupported snapshot manifest schema %q", manifest.Schema)
	}
	env := *manifest.EvidenceEnvelope
	vr := VerifyEnvelope(env, PayloadSnapshotManifest, trust)
	if !vr.Trusted {
		return vr, fmt.Errorf("snapshot manifest authentication failed: %s", vr.Status)
	}
	var signed SnapshotEvidenceManifest
	if err := decodeStrictJSON(env.Payload, &signed); err != nil {
		vr.Status = SigMalformed
		vr.Trusted = false
		return vr, fmt.Errorf("decode signed snapshot manifest: %w", err)
	}
	if signed.EvidenceEnvelope != nil {
		vr.Status = SigInvalid
		vr.Trusted = false
		return vr, fmt.Errorf("nested snapshot manifest envelope rejected")
	}
	outer := manifest
	outer.EvidenceEnvelope = nil
	want, err := CanonicalJSON(outer)
	if err != nil {
		return vr, err
	}
	got, err := CanonicalJSON(signed)
	if err != nil {
		return vr, err
	}
	if !bytes.Equal(want, got) {
		vr.Status = SigInvalid
		vr.Trusted = false
		return vr, fmt.Errorf("signed snapshot manifest payload mismatch")
	}
	return vr, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing JSON content")
	}
	return nil
}
