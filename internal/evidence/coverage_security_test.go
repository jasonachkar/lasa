package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecurityCanonicalJSONTypesAndErrors(t *testing.T) {
	// Exercise nil, bool (true & false), numbers, strings, slices, nested maps.
	input := map[string]any{
		"nil":   nil,
		"t":     true,
		"f":     false,
		"num":   123456789012345,
		"arr":   []any{1, "two", false, nil, map[string]any{"b": 2, "a": 1}},
		"quote": "hello \"world\"\n",
	}
	raw, err := CanonicalJSON(input)
	if err != nil {
		t.Fatalf("CanonicalJSON failed: %v", err)
	}
	wantSub := `"arr":[1,"two",false,null,{"a":1,"b":2}]`
	if !bytes.Contains(raw, []byte(wantSub)) {
		t.Fatalf("canonical JSON %s missing %s", raw, wantSub)
	}

	// Unmarshalable value rejected by both CanonicalJSON and CanonicalDigest.
	if _, err := CanonicalJSON(make(chan int)); err == nil {
		t.Fatal("expected error for unmarshalable chan")
	}
	if _, _, err := CanonicalDigest(make(chan int)); err == nil {
		t.Fatal("expected error from CanonicalDigest for unmarshalable chan")
	}

	// Direct writeCanonical edge cases: float64 fallback and unsupported type propagation.
	var buf bytes.Buffer
	if err := writeCanonical(&buf, float64(3.5)); err != nil || buf.String() != "3.5" {
		t.Fatalf("writeCanonical float64 = %q, err=%v", buf.String(), err)
	}
	buf.Reset()
	if err := writeCanonical(&buf, struct{}{}); err == nil {
		t.Fatal("expected error for unsupported type in writeCanonical")
	}
	buf.Reset()
	if err := writeCanonical(&buf, []any{"ok", struct{}{}}); err == nil {
		t.Fatal("expected error propagation from slice element in writeCanonical")
	}
	buf.Reset()
	if err := writeCanonical(&buf, map[string]any{"k": struct{}{}}); err == nil {
		t.Fatal("expected error propagation from map value in writeCanonical")
	}
}

func TestSecurityEnvelopeTamperAndErrorPaths(t *testing.T) {
	// SignPayload error paths: nil KeyPair, invalid private key size, unmarshalable payload, zero time default.
	if _, err := SignPayload(nil, PayloadJournal, map[string]any{"a": 1}, "h1", time.Time{}, 1, ""); err == nil {
		t.Fatal("expected error signing with nil KeyPair")
	}
	if _, err := SignPayload(&KeyPair{Private: ed25519.PrivateKey("short")}, PayloadJournal, map[string]any{"a": 1}, "h1", time.Time{}, 1, ""); err == nil {
		t.Fatal("expected error signing with short private key")
	}

	kp, err := GenerateKeyPair("zero-time", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if kp.Record.CreatedAt.IsZero() {
		t.Fatal("expected GenerateKeyPair to populate CreatedAt when zero time passed")
	}
	if _, err := SignPayload(kp, PayloadJournal, make(chan int), "h1", time.Time{}, 1, ""); err == nil {
		t.Fatal("expected error signing unmarshalable payload")
	}

	env, err := SignPayload(kp, PayloadJournal, map[string]any{"seq": 1}, "h1", time.Time{}, 1, "")
	if err != nil {
		t.Fatalf("SignPayload zero time failed: %v", err)
	}
	if env.SignedAt.IsZero() {
		t.Fatal("expected SignedAt defaulted when zero time passed")
	}

	ts := TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []PublicKeyRecord{kp.Record}}

	// Domain separation tamper: mismatched SigningContext rejected before signature verification.
	badCtx := env
	badCtx.SigningContext = DomainSeparatedDigest(PayloadRollback, env.PayloadDigest)
	if vr := VerifyEnvelope(badCtx, PayloadJournal, ts); vr.Status != SigInvalid || vr.Trusted {
		t.Fatalf("expected SigInvalid for SigningContext mismatch, got %+v", vr)
	}

	// Corrupted public key hex inside trust store rejected as SigMalformed.
	badHexRec := kp.Record
	badHexRec.PublicKey = "not-valid-hex"
	vrBadHex := VerifyEnvelope(env, PayloadJournal, TrustStore{Keys: []PublicKeyRecord{badHexRec}})
	if vrBadHex.Status != SigMalformed || vrBadHex.Trusted {
		t.Fatalf("expected SigMalformed for corrupted trust store pubkey, got %+v", vrBadHex)
	}

	// Poisoned trust store where KeyID matches envelope but PublicKey belongs to a different key -> SigKeyIDMismatch.
	otherKP, err := GenerateKeyPair("other", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	poisonRec := kp.Record
	poisonRec.PublicKey = otherKP.Record.PublicKey
	vrPoison := VerifyEnvelope(env, PayloadJournal, TrustStore{Keys: []PublicKeyRecord{poisonRec}})
	if vrPoison.Status != SigKeyIDMismatch || vrPoison.Trusted {
		t.Fatalf("expected SigKeyIDMismatch for poisoned trust store record, got %+v", vrPoison)
	}

	// Invalid JSON inside RawMessage payload with matching digest -> canonicalization fails -> SigMalformed.
	malPayload := env
	malPayload.Payload = json.RawMessage(`{invalid-json`)
	sum := sha256SumBytes([]byte(malPayload.Payload))
	malPayload.PayloadDigest = hex.EncodeToString(sum[:])
	malPayload.SigningContext = DomainSeparatedDigest(malPayload.PayloadType, malPayload.PayloadDigest)
	vrMalCanon := VerifyEnvelope(malPayload, PayloadJournal, ts)
	if vrMalCanon.Status != SigMalformed || vrMalCanon.Trusted {
		t.Fatalf("expected SigMalformed when envelope body fails canonicalization, got %+v", vrMalCanon)
	}
}

func TestSecurityKeysCommonValidationAndHelpers(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("primary", now)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := GenerateKeyPair("secondary", now)
	if err != nil {
		t.Fatal(err)
	}

	// ParsePublicKeyRecord: invalid JSON, bad schema, bad algorithm, bad hex, auto-filled KeyID.
	if _, err := ParsePublicKeyRecord([]byte("{bad")); err == nil {
		t.Fatal("expected error for invalid public key JSON")
	}
	badSchema := kp.Record
	badSchema.Schema = "lasa.evidence-pubkey/v99"
	raw, _ := json.Marshal(badSchema)
	if _, err := ParsePublicKeyRecord(raw); err == nil {
		t.Fatal("expected error for unsupported public key schema")
	}
	badAlg := kp.Record
	badAlg.Algorithm = "ecdsa"
	raw, _ = json.Marshal(badAlg)
	if _, err := ParsePublicKeyRecord(raw); err == nil {
		t.Fatal("expected error for unsupported public key algorithm")
	}
	badPub := kp.Record
	badPub.PublicKey = "deadbeef"
	raw, _ = json.Marshal(badPub)
	if _, err := ParsePublicKeyRecord(raw); err == nil {
		t.Fatal("expected error for short public key bytes")
	}
	noID := kp.Record
	noID.KeyID = ""
	noID.Schema = ""
	noID.Algorithm = ""
	raw, _ = json.Marshal(noID)
	parsed, err := ParsePublicKeyRecord(raw)
	if err != nil {
		t.Fatalf("ParsePublicKeyRecord with omitted key_id failed: %v", err)
	}
	if parsed.KeyID != kp.Record.KeyID || parsed.Schema != "lasa.evidence-pubkey/v1" || parsed.Algorithm != AlgEd25519 {
		t.Fatalf("unexpected normalized public key record: %+v", parsed)
	}

	// LookupTrustedKey with multiple keys (skips non-matching first key).
	ts := TrustStore{Keys: []PublicKeyRecord{kp.Record, kp2.Record}}
	gotRec, status := LookupTrustedKey(ts, kp2.Record.KeyID)
	if status != "trusted" || gotRec.KeyID != kp2.Record.KeyID {
		t.Fatalf("LookupTrustedKey second key failed: status=%q rec=%+v", status, gotRec)
	}

	// LoadPublicKeyRecord / readBoundedRegularFile error paths.
	dir := t.TempDir()
	if _, err := LoadPublicKeyRecord(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing public key file")
	}
	if _, err := LoadPublicKeyRecord(dir); err == nil {
		t.Fatal("expected error for directory public key path")
	}
	oversizedPath := filepath.Join(dir, "oversized.pub.json")
	if err := os.WriteFile(oversizedPath, make([]byte, maxPublicKeyBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKeyRecord(oversizedPath); err == nil {
		t.Fatal("expected error for oversized public key file")
	}

	// validateKeyPairConsistency error paths.
	if err := validateKeyPairConsistency(nil); err == nil {
		t.Fatal("expected error for nil KeyPair")
	}
	if err := validateKeyPairConsistency(&KeyPair{Private: ed25519.PrivateKey("short")}); err == nil {
		t.Fatal("expected error for wrong private key size")
	}
	// Corrupted private key (public half mutated so seed reconstruction mismatches).
	corruptPriv := append(ed25519.PrivateKey(nil), kp.Private...)
	corruptPriv[len(corruptPriv)-1] ^= 0xff
	if err := validateKeyPairConsistency(&KeyPair{Private: corruptPriv, Public: kp.Public, Record: kp.Record}); err == nil {
		t.Fatal("expected error for corrupted private key seed mismatch")
	}
	if err := validateKeyPairConsistency(&KeyPair{Private: kp.Private, Public: kp2.Public, Record: kp.Record}); err == nil {
		t.Fatal("expected error when Public does not match Private")
	}
	otherFP := kp2.Record.KeyID
	badIDRec := kp.Record
	badIDRec.KeyID = otherFP
	if err := validateKeyPairConsistency(&KeyPair{Private: kp.Private, Public: kp.Public, Record: badIDRec}); err == nil {
		t.Fatal("expected error when Record.KeyID mismatches")
	}
	badAlgRec := kp.Record
	badAlgRec.Algorithm = "rsa"
	if err := validateKeyPairConsistency(&KeyPair{Private: kp.Private, Public: kp.Public, Record: badAlgRec}); err == nil {
		t.Fatal("expected error when Record.Algorithm unsupported")
	}
	badSchemaRec := kp.Record
	badSchemaRec.Schema = "v999"
	if err := validateKeyPairConsistency(&KeyPair{Private: kp.Private, Public: kp.Public, Record: badSchemaRec}); err == nil {
		t.Fatal("expected error when Record.Schema unsupported")
	}
	badHexPubRec := kp.Record
	badHexPubRec.PublicKey = "zzzz"
	if err := validateKeyPairConsistency(&KeyPair{Private: kp.Private, Public: kp.Public, Record: badHexPubRec}); err == nil {
		t.Fatal("expected error when Record.PublicKey invalid hex")
	}
	wrongPubRec := kp.Record
	wrongPubRec.PublicKey = kp2.Record.PublicKey
	if err := validateKeyPairConsistency(&KeyPair{Private: kp.Private, Public: kp.Public, Record: wrongPubRec}); err == nil {
		t.Fatal("expected error when Record.PublicKey bytes mismatch private key")
	}

	// bytesEqual length mismatch.
	if bytesEqual([]byte{1, 2}, []byte{1}) {
		t.Fatal("bytesEqual returned true for differing lengths")
	}

	// strictDecodeJSONBytes unknown field & trailing JSON.
	var dst PublicKeyRecord
	if err := strictDecodeJSONBytes([]byte(`{"unknown_field":1}`), &dst); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}
	if err := strictDecodeJSONBytes([]byte(`{"key_id":"a"}{"key_id":"b"}`), &dst); err == nil {
		t.Fatal("expected error for trailing JSON content")
	}
	if err := strictDecodeJSONBytes([]byte(`{"key_id":"a"} ]`), &dst); err == nil {
		t.Fatal("expected error for trailing closing bracket in strictDecodeJSONBytes")
	}
	if err := strictDecodeJSONBytes([]byte(`{"key_id":"a"} garbage`), &dst); err == nil {
		t.Fatal("expected error for trailing garbage in strictDecodeJSONBytes")
	}
}

func TestSecuritySnapshotManifestSignAndVerify(t *testing.T) {
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("manifest-key", now)
	if err != nil {
		t.Fatal(err)
	}
	ts := TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []PublicKeyRecord{kp.Record}}

	// SignSnapshotManifest validation failures.
	validInput := SnapshotEvidenceManifest{
		EvidenceDigest:       strings.Repeat("a", 64),
		EvidenceDigestSchema: "lasa.evidence-digest/v1",
		ScanID:               "scan-123",
		HostID:               "host-abc",
		BootID:               "boot-1",
	}
	if _, err := SignSnapshotManifest(nil, validInput, now); err == nil {
		t.Fatal("expected error with nil KeyPair")
	}
	noDigest := validInput
	noDigest.EvidenceDigest = "   "
	if _, err := SignSnapshotManifest(kp, noDigest, now); err == nil {
		t.Fatal("expected error with empty evidence_digest")
	}
	noScan := validInput
	noScan.ScanID = ""
	if _, err := SignSnapshotManifest(kp, noScan, now); err == nil {
		t.Fatal("expected error with empty scan_id")
	}
	noHost := validInput
	noHost.HostID = ""
	if _, err := SignSnapshotManifest(kp, noHost, now); err == nil {
		t.Fatal("expected error with empty host_id")
	}
	badKP := &KeyPair{Private: ed25519.PrivateKey("bad"), Public: kp.Public, Record: kp.Record}
	if _, err := SignSnapshotManifest(badKP, validInput, now); err == nil {
		t.Fatal("expected SignPayload error to propagate")
	}

	// Sign with zero time and defaulted Schema & CollectionOrigin.
	signed, err := SignSnapshotManifest(kp, validInput, time.Time{})
	if err != nil {
		t.Fatalf("SignSnapshotManifest failed: %v", err)
	}
	if signed.Schema != SnapshotManifestSchemaV1 || signed.CollectionOrigin != OriginLocallyCollectedSigned || signed.SignedAt.IsZero() {
		t.Fatalf("expected defaults populated on signed manifest: %+v", signed)
	}

	// Valid verification against trusted key.
	vr, err := VerifySnapshotManifest(signed, ts)
	if err != nil || !vr.Trusted || vr.Status != SigTrusted {
		t.Fatalf("VerifySnapshotManifest valid failed: vr=%+v err=%v", vr, err)
	}

	// Unsigned manifest rejected.
	unsigned := signed
	unsigned.EvidenceEnvelope = nil
	if vr, err := VerifySnapshotManifest(unsigned, ts); err == nil || vr.Status != SigUnsigned {
		t.Fatalf("expected SigUnsigned for unsigned manifest, got vr=%+v err=%v", vr, err)
	}

	// Wrong schema rejected.
	badSchema := signed
	badSchema.Schema = "lasa.snapshot-evidence-manifest/v99"
	if vr, err := VerifySnapshotManifest(badSchema, ts); err == nil || vr.Status != SigInvalid {
		t.Fatalf("expected SigInvalid for unsupported manifest schema, got vr=%+v err=%v", vr, err)
	}

	// Untrusted / unknown key rejected.
	if vr, err := VerifySnapshotManifest(signed, TrustStore{}); err == nil || vr.Trusted || vr.Status != SigUnknownKey {
		t.Fatalf("expected SigUnknownKey with empty trust store, got vr=%+v err=%v", vr, err)
	}

	// Outer field tampered after signing (envelope signature valid, outer manifest differs from signed payload).
	tamperedOuter := signed
	tamperedOuter.EvidenceDigest = strings.Repeat("b", 64)
	if vr, err := VerifySnapshotManifest(tamperedOuter, ts); err == nil || vr.Trusted || vr.Status != SigInvalid {
		t.Fatalf("expected SigInvalid for tampered outer manifest field, got vr=%+v err=%v", vr, err)
	}

	// Signed envelope whose payload contains unknown JSON fields -> decodeStrictJSON fails -> SigMalformed.
	envUnknownField, err := SignPayload(kp, PayloadSnapshotManifest, map[string]any{
		"schema":          SnapshotManifestSchemaV1,
		"evidence_digest": validInput.EvidenceDigest,
		"scan_id":         validInput.ScanID,
		"host_id":         validInput.HostID,
		"evil_extra":      true,
	}, validInput.HostID, now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	mUnknown := signed
	mUnknown.EvidenceEnvelope = &envUnknownField
	if vr, err := VerifySnapshotManifest(mUnknown, ts); err == nil || vr.Trusted || vr.Status != SigMalformed {
		t.Fatalf("expected SigMalformed for unknown field in signed payload, got vr=%+v err=%v", vr, err)
	}

	// Nested EvidenceEnvelope inside signed payload must be rejected!
	nestedPayload := signed
	nestedEnv, err := SignPayload(kp, PayloadSnapshotManifest, nestedPayload, validInput.HostID, now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	mNested := signed
	mNested.EvidenceEnvelope = &nestedEnv
	if vr, err := VerifySnapshotManifest(mNested, ts); err == nil || vr.Trusted || vr.Status != SigInvalid {
		t.Fatalf("expected SigInvalid for nested manifest envelope, got vr=%+v err=%v", vr, err)
	}

	// decodeStrictJSON trailing content check.
	var tmp SnapshotEvidenceManifest
	if err := decodeStrictJSON([]byte(`{}`+`{}`), &tmp); err == nil {
		t.Fatal("expected trailing JSON error from decodeStrictJSON")
	}
	if err := decodeStrictJSON([]byte(`{} ]`), &tmp); err == nil {
		t.Fatal("expected trailing closing bracket error from decodeStrictJSON")
	}
	if err := decodeStrictJSON([]byte(`{} garbage`), &tmp); err == nil {
		t.Fatal("expected trailing garbage error from decodeStrictJSON")
	}
}
