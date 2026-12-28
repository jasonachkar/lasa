package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Signature verification / trust classifications.
const (
	SigUnsigned = "unsigned"
	SigInvalid  = "invalid_signature"
	// SigUnknownKey means the key_id is not in the trust store; mathematical
	// verification was NOT performed because no independently trusted public key
	// was available. Do not interpret this as a verified signature.
	SigUnknownKey = "unknown_key_signature_unverified"
	// SigUntrustedValid means the signature verified mathematically against an
	// explicitly configured but untrusted/non-accepted key record.
	SigUntrustedValid    = "valid_signature_untrusted_key"
	SigTrusted           = "valid_signature_trusted_key"
	SigRevokedKey        = "valid_signature_revoked_key"
	SigUnsupportedSchema = "unsupported_signature_schema"
	SigWrongArtifactType = "wrong_artifact_type"
	SigAlgorithmMismatch = "unsupported_signature_algorithm"
	SigKeyIDMismatch     = "key_id_mismatch"
	SigMalformed         = "malformed_signature"
)

// Envelope is a versioned signed evidence wrapper with domain separation.
type Envelope struct {
	Schema         string          `json:"schema"` // lasa.evidence-envelope/v1
	PayloadType    string          `json:"payload_type"`
	Algorithm      string          `json:"algorithm"`
	KeyID          string          `json:"key_id"`
	PayloadDigest  string          `json:"payload_digest"`
	SigningContext string          `json:"signing_context,omitempty"`
	HostID         string          `json:"host_id,omitempty"`
	SignedAt       time.Time       `json:"signed_at"`
	Sequence       uint64          `json:"sequence,omitempty"`
	PreviousDigest string          `json:"previous_digest,omitempty"`
	Signature      string          `json:"signature"` // hex-encoded Ed25519 signature
	Payload        json.RawMessage `json:"payload"`
}

// envelopeSignBody is the canonical structure signed (excludes Signature).
type envelopeSignBody struct {
	Schema         string          `json:"schema"`
	PayloadType    string          `json:"payload_type"`
	Algorithm      string          `json:"algorithm"`
	KeyID          string          `json:"key_id"`
	PayloadDigest  string          `json:"payload_digest"`
	SigningContext string          `json:"signing_context,omitempty"`
	HostID         string          `json:"host_id,omitempty"`
	SignedAt       time.Time       `json:"signed_at"`
	Sequence       uint64          `json:"sequence,omitempty"`
	PreviousDigest string          `json:"previous_digest,omitempty"`
	Payload        json.RawMessage `json:"payload"`
}

// SignPayload creates an authenticated envelope over payload for the given type.
func SignPayload(kp *KeyPair, payloadType string, payload any, hostID string, now time.Time, seq uint64, prevDigest string) (Envelope, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("signing identity unavailable")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	payloadRaw, err := CanonicalJSON(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("canonical payload: %w", err)
	}
	// Digest the exact canonical payload bytes (do not re-parse RawMessage).
	sum := sha256SumBytes(payloadRaw)
	payloadDigest := hex.EncodeToString(sum[:])
	body := envelopeSignBody{
		Schema:         EnvelopeSchemaV1,
		PayloadType:    payloadType,
		Algorithm:      AlgEd25519,
		KeyID:          kp.Record.KeyID,
		PayloadDigest:  payloadDigest,
		SigningContext: DomainSeparatedDigest(payloadType, payloadDigest),
		HostID:         hostID,
		SignedAt:       now.UTC(),
		Sequence:       seq,
		PreviousDigest: prevDigest,
		Payload:        json.RawMessage(payloadRaw),
	}
	canon, err := CanonicalJSON(body)
	if err != nil {
		return Envelope{}, err
	}
	sig := ed25519.Sign(kp.Private, canon)
	return Envelope{
		Schema:         body.Schema,
		PayloadType:    body.PayloadType,
		Algorithm:      body.Algorithm,
		KeyID:          body.KeyID,
		PayloadDigest:  body.PayloadDigest,
		SigningContext: body.SigningContext,
		HostID:         body.HostID,
		SignedAt:       body.SignedAt,
		Sequence:       body.Sequence,
		PreviousDigest: body.PreviousDigest,
		Signature:      hex.EncodeToString(sig),
		Payload:        body.Payload,
	}, nil
}

// VerifyResult reports signature verification against an explicit trust store.
type VerifyResult struct {
	Status      string `json:"status"`
	KeyID       string `json:"key_id,omitempty"`
	PayloadType string `json:"payload_type,omitempty"`
	Trusted     bool   `json:"trusted"`
	Detail      string `json:"detail"`
}

// VerifyEnvelope validates schema, algorithm, payload digest, signature, and
// independently configured trust. A mathematically valid signature from an
// unknown key is NEVER treated as trusted.
func VerifyEnvelope(env Envelope, expectedType string, ts TrustStore) VerifyResult {
	res := VerifyResult{KeyID: env.KeyID, PayloadType: env.PayloadType}
	if env.Schema != EnvelopeSchemaV1 {
		res.Status = SigUnsupportedSchema
		res.Detail = fmt.Sprintf("unsupported envelope schema %q", env.Schema)
		return res
	}
	if expectedType != "" && env.PayloadType != expectedType {
		res.Status = SigWrongArtifactType
		res.Detail = fmt.Sprintf("envelope payload_type %q does not match expected %q", env.PayloadType, expectedType)
		return res
	}
	if env.Algorithm != AlgEd25519 {
		res.Status = SigAlgorithmMismatch
		res.Detail = fmt.Sprintf("unsupported signature algorithm %q", env.Algorithm)
		return res
	}
	if strings.TrimSpace(env.Signature) == "" {
		res.Status = SigUnsigned
		res.Detail = "envelope signature is missing"
		return res
	}
	sig, err := hex.DecodeString(strings.TrimSpace(env.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		res.Status = SigMalformed
		res.Detail = "malformed signature encoding"
		return res
	}
	// JSON encoders can indent an embedded RawMessage. Remove insignificant
	// whitespace only. Decoding into a map would discard duplicate members,
	// and normalizing strings could mask changes to signed data.
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		res.Status = SigMalformed
		res.Detail = "invalid signed payload"
		return res
	}
	sum := sha256SumBytes(compact.Bytes())
	wantDigest := hex.EncodeToString(sum[:])
	if !strings.EqualFold(wantDigest, env.PayloadDigest) {
		res.Status = SigInvalid
		res.Detail = "payload digest mismatch (payload modified after signing)"
		return res
	}
	wantCtx := DomainSeparatedDigest(env.PayloadType, env.PayloadDigest)
	if env.SigningContext != "" && env.SigningContext != wantCtx {
		res.Status = SigInvalid
		res.Detail = "signing context mismatch (domain separation failure)"
		return res
	}
	rec, trustStatus := LookupTrustedKey(ts, env.KeyID)
	var pub ed25519.PublicKey
	switch trustStatus {
	case "trusted", "revoked":
		pub, err = decodePublicKeyHex(rec.PublicKey)
		if err != nil {
			res.Status = SigMalformed
			res.Detail = "trusted key record has invalid public key encoding"
			return res
		}
		if FingerprintPublicKey(pub) != env.KeyID {
			res.Status = SigKeyIDMismatch
			res.Detail = "envelope key_id does not match trusted public key bytes"
			return res
		}
	default:
		// Unknown key: do NOT claim mathematical validity without an independently
		// trusted public key. Self-declared keys in the artifact never establish trust.
		res.Status = SigUnknownKey
		res.Detail = fmt.Sprintf("signature key_id %q is not in the independently configured trust store; signature math was not verified", env.KeyID)
		return res
	}
	body := envelopeSignBody{
		Schema:         env.Schema,
		PayloadType:    env.PayloadType,
		Algorithm:      env.Algorithm,
		KeyID:          env.KeyID,
		PayloadDigest:  env.PayloadDigest,
		SigningContext: env.SigningContext,
		HostID:         env.HostID,
		SignedAt:       env.SignedAt,
		Sequence:       env.Sequence,
		PreviousDigest: env.PreviousDigest,
		Payload:        env.Payload,
	}
	canon, err := CanonicalJSON(body)
	if err != nil {
		res.Status = SigMalformed
		res.Detail = "canonicalization of envelope body failed"
		return res
	}
	if !ed25519.Verify(pub, canon, sig) {
		res.Status = SigInvalid
		res.Detail = "Ed25519 signature verification failed"
		return res
	}
	if trustStatus == "revoked" {
		res.Status = SigRevokedKey
		res.Detail = fmt.Sprintf("signature is valid but key %q is revoked", env.KeyID)
		return res
	}
	res.Status = SigTrusted
	res.Trusted = true
	res.Detail = fmt.Sprintf("Ed25519 signature verified against trusted key %s", env.KeyID)
	return res
}

func sha256SumBytes(b []byte) [32]byte {
	return sha256.Sum256(b)
}
