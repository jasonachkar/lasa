package remediation

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/evidence"
)

// CanonicalJournalBody returns the deterministic JSON representation of a journal
// excluding its own signature envelope and nested lifecycle-event envelopes.
// Nested signatures are never included inside signed bodies.
func CanonicalJournalBody(journal ExecutionJournal) ([]byte, error) {
	body := journal
	body.EvidenceEnvelope = nil
	if len(body.Events) > 0 {
		stripped := make([]ExecutionLifecycleEvent, len(body.Events))
		copy(stripped, body.Events)
		for i := range stripped {
			stripped[i].EvidenceEnvelope = nil
		}
		body.Events = stripped
	}
	return evidence.CanonicalJSON(body)
}

// AuthenticateJournal verifies the envelope against independently trusted keys,
// strictly decodes the signed payload, and requires exact canonical equality
// between the outer journal body (envelope stripped) and the signed payload body.
// The returned journal is the authoritative execution data for correlation.
func AuthenticateJournal(outer ExecutionJournal, trust evidence.TrustStore) (ExecutionJournal, evidence.VerifyResult, error) {
	var empty evidence.VerifyResult
	if outer.EvidenceEnvelope == nil {
		empty.Status = evidence.SigUnsigned
		empty.Detail = "execution journal has no evidence envelope signature"
		return ExecutionJournal{}, empty, fmt.Errorf("unsigned journal")
	}
	env := *outer.EvidenceEnvelope
	if strings.TrimSpace(env.PayloadType) == "" {
		empty.Status = evidence.SigWrongArtifactType
		empty.Detail = "evidence envelope missing payload_type"
		return ExecutionJournal{}, empty, fmt.Errorf("missing payload_type")
	}
	vr := evidence.VerifyEnvelope(env, evidence.PayloadJournal, trust)
	if !vr.Trusted {
		return ExecutionJournal{}, vr, fmt.Errorf("journal authentication failed: %s", vr.Status)
	}
	var signedJournal ExecutionJournal
	if err := StrictDecodeJSON(env.Payload, &signedJournal); err != nil {
		vr.Status = evidence.SigMalformed
		vr.Detail = "signed journal payload decode failed: " + err.Error()
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("decode signed journal payload: %w", err)
	}
	if signedJournal.EvidenceEnvelope != nil {
		vr.Status = evidence.SigInvalid
		vr.Detail = "nested journal evidence envelope rejected"
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("nested journal envelope rejected")
	}
	if signedJournal.Schema != "lasa.remediation-journal/v1" {
		vr.Status = evidence.SigInvalid
		vr.Detail = fmt.Sprintf("signed journal schema %q unsupported", signedJournal.Schema)
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("unsupported signed journal schema")
	}
	if signedJournal.HostID == "" || env.HostID != signedJournal.HostID {
		vr.Status = evidence.SigInvalid
		vr.Detail = fmt.Sprintf("journal envelope host_id %q does not match signed journal host_id %q", env.HostID, signedJournal.HostID)
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("journal envelope host_id mismatch")
	}
	if env.Sequence != signedJournal.LifecycleHeadSequence {
		vr.Status = evidence.SigInvalid
		vr.Detail = fmt.Sprintf("journal envelope sequence %d does not match lifecycle_head_sequence %d", env.Sequence, signedJournal.LifecycleHeadSequence)
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("journal envelope sequence mismatch")
	}
	if env.PreviousDigest != signedJournal.LifecycleHeadDigest {
		vr.Status = evidence.SigInvalid
		vr.Detail = "journal envelope previous_digest does not match lifecycle_head_digest"
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("journal envelope previous_digest mismatch")
	}
	outerBody, err := CanonicalJournalBody(outer)
	if err != nil {
		return ExecutionJournal{}, vr, err
	}
	signedBody, err := CanonicalJournalBody(signedJournal)
	if err != nil {
		return ExecutionJournal{}, vr, err
	}
	if !bytes.Equal(outerBody, signedBody) {
		vr.Status = evidence.SigInvalid
		vr.Detail = "signed journal payload mismatch: outer journal body differs from authenticated envelope payload"
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("signed journal payload mismatch")
	}
	// Preserve the verified envelope on the authoritative body for reporting.
	signedJournal.EvidenceEnvelope = outer.EvidenceEnvelope
	// Restore per-event envelopes from the outer journal (stripped during
	// canonical comparison) then authenticate the lifecycle chain with strict
	// signer continuity against the outer journal envelope KeyID.
	if len(outer.Events) == len(signedJournal.Events) {
		for i := range signedJournal.Events {
			signedJournal.Events[i].EvidenceEnvelope = outer.Events[i].EvidenceEnvelope
		}
	}
	if err := ValidateLifecycleHistory(signedJournal, LifecycleValidationOptions{
		RequireAuthenticated: true,
		Trust:                trust,
		ExpectedOuterKeyID:   env.KeyID,
	}); err != nil {
		vr.Status = evidence.SigInvalid
		vr.Detail = "authenticated journal lifecycle history invalid: " + err.Error()
		vr.Trusted = false
		return ExecutionJournal{}, vr, fmt.Errorf("lifecycle history invalid: %w", err)
	}
	return signedJournal, vr, nil
}

func buildTrustStore(opts VerifyOptions) (evidence.TrustStore, error) {
	return mergeTrustSources(opts.TrustStoreDir, opts.TrustedKeyPath, "")
}

func mergeTrustSources(trustStoreDir, trustedKeyPath, signingKeyDir string) (evidence.TrustStore, error) {
	ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1"}
	if strings.TrimSpace(trustStoreDir) != "" {
		store, err := evidence.LoadTrustStore(trustStoreDir)
		if err != nil {
			return evidence.TrustStore{}, err
		}
		ts = store
	}
	if strings.TrimSpace(trustedKeyPath) != "" {
		rec, err := evidence.LoadPublicKeyRecord(trustedKeyPath)
		if err != nil {
			return evidence.TrustStore{}, err
		}
		for _, existing := range ts.Keys {
			if existing.KeyID == rec.KeyID && existing.Revoked {
				return evidence.TrustStore{}, fmt.Errorf("trusted key %q is revoked in trust store and cannot be re-trusted via --trusted-key", rec.KeyID)
			}
		}
		ts.Keys = append(ts.Keys, rec)
	}
	// When no independent trust material is configured, the signing identity's
	// public key may authenticate a journal that was signed by that same key_id.
	// This never invents trust for a different key.
	if len(ts.Keys) == 0 && strings.TrimSpace(signingKeyDir) != "" {
		kp, err := evidence.LoadSigningIdentity(signingKeyDir)
		if err != nil {
			return evidence.TrustStore{}, fmt.Errorf("load signing identity for trust bootstrap: %w", err)
		}
		ts.Keys = append(ts.Keys, kp.Record)
	}
	if len(ts.Keys) == 0 {
		return evidence.TrustStore{}, fmt.Errorf("no trusted public keys configured for journal authentication")
	}
	return ts, nil
}
