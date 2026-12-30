//go:build linux || darwin

package evidence

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSignAndVerifyTrustedUnknownRevoked(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("test", now)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"plan_digest": "abc", "host_id": "h1", "records": []any{}}
	env, err := SignPayload(kp, PayloadJournal, payload, "h1", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}

	ts := TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []PublicKeyRecord{kp.Record}}
	vr := VerifyEnvelope(env, PayloadJournal, ts)
	if !vr.Trusted || vr.Status != SigTrusted {
		t.Fatalf("expected trusted signature, got %+v", vr)
	}

	// Unknown key store.
	vrUnk := VerifyEnvelope(env, PayloadJournal, TrustStore{Schema: "lasa.evidence-trust-store/v1"})
	if vrUnk.Status != SigUnknownKey || vrUnk.Trusted {
		t.Fatalf("expected unknown key, got %+v", vrUnk)
	}

	// Wrong artifact type.
	vrType := VerifyEnvelope(env, PayloadRollback, ts)
	if vrType.Status != SigWrongArtifactType {
		t.Fatalf("expected wrong artifact type, got %+v", vrType)
	}

	// Tampered payload.
	tampered := env
	tampered.Payload = json.RawMessage(`{"plan_digest":"evil"}`)
	vrTamper := VerifyEnvelope(tampered, PayloadJournal, ts)
	if vrTamper.Status != SigInvalid {
		t.Fatalf("expected invalid after payload tamper, got %+v", vrTamper)
	}

	// Modified signature bytes.
	badSig := env
	badSig.Signature = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	vrBad := VerifyEnvelope(badSig, PayloadJournal, ts)
	if vrBad.Status != SigInvalid {
		t.Fatalf("expected invalid signature, got %+v", vrBad)
	}

	// Missing signature.
	unsigned := env
	unsigned.Signature = ""
	vrMiss := VerifyEnvelope(unsigned, PayloadJournal, ts)
	if vrMiss.Status != SigUnsigned {
		t.Fatalf("expected unsigned, got %+v", vrMiss)
	}

	// Malformed signature encoding.
	mal := env
	mal.Signature = "not-hex"
	vrMal := VerifyEnvelope(mal, PayloadJournal, ts)
	if vrMal.Status != SigMalformed {
		t.Fatalf("expected malformed, got %+v", vrMal)
	}

	// Unsupported schema.
	badSchema := env
	badSchema.Schema = "lasa.evidence-envelope/v999"
	vrSchema := VerifyEnvelope(badSchema, PayloadJournal, ts)
	if vrSchema.Status != SigUnsupportedSchema {
		t.Fatalf("expected unsupported schema, got %+v", vrSchema)
	}

	// Wrong algorithm.
	badAlg := env
	badAlg.Algorithm = "rsa"
	vrAlg := VerifyEnvelope(badAlg, PayloadJournal, ts)
	if vrAlg.Status != SigAlgorithmMismatch {
		t.Fatalf("expected algorithm mismatch, got %+v", vrAlg)
	}

	// Revoked key.
	revoked := kp.Record
	revoked.Revoked = true
	revoked.RevokedAt = now
	vrRev := VerifyEnvelope(env, PayloadJournal, TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []PublicKeyRecord{revoked}})
	if vrRev.Status != SigRevokedKey || vrRev.Trusted {
		t.Fatalf("expected revoked key status, got %+v", vrRev)
	}
}

func TestKeyLifecyclePermissionsAndOverwrite(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	kp, err := InitSigningIdentity(dir, "unit-test", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if kp.Record.KeyID == "" {
		t.Fatal("missing key id")
	}
	if _, err := InitSigningIdentity(dir, "unit-test", false, now); err == nil {
		t.Fatal("expected refuse overwrite without force")
	}
	if _, err := InitSigningIdentity(dir, "rotated", true, now); err != nil {
		t.Fatalf("force rotate failed: %v", err)
	}
	loaded, err := LoadSigningIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "exported.pub.json")
	if err := ExportPublicKey(loaded, pubPath); err != nil {
		t.Fatal(err)
	}
	rec, err := LoadPublicKeyRecord(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := TrustPublicKey(dir, rec); err != nil {
		t.Fatal(err)
	}
	ts, err := LoadTrustStore(dir)
	if err != nil || len(ts.Keys) != 1 {
		t.Fatalf("trust store load failed: %v %+v", err, ts)
	}
	if err := RevokeTrustedKey(dir, rec.KeyID, now); err != nil {
		t.Fatal(err)
	}
	ts2, _ := LoadTrustStore(dir)
	if len(ts2.Keys) != 1 || !ts2.Keys[0].Revoked {
		t.Fatalf("expected revoked key in store, got %+v", ts2)
	}

	// Wrong directory permissions.
	badDir := t.TempDir()
	if err := os.Chmod(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InitSigningIdentity(badDir, "x", false, now); err == nil {
		t.Fatal("expected refuse non-0700 key directory")
	}

	// Symlink private key path rejection on load.
	symDir := t.TempDir()
	if err := os.Chmod(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kp2, err := InitSigningIdentity(symDir, "sym", false, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = kp2
	priv := filepath.Join(symDir, PrivateKeyFileName)
	backup := priv + ".bak"
	if err := os.Rename(priv, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backup, priv); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(symDir); err == nil {
		t.Fatal("expected refuse symlink private key")
	}

	// Group-readable private key rejected.
	okDir := t.TempDir()
	if err := os.Chmod(okDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InitSigningIdentity(okDir, "perm", false, now); err != nil {
		t.Fatal(err)
	}
	privOK := filepath.Join(okDir, PrivateKeyFileName)
	if err := os.Chmod(privOK, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(okDir); err == nil {
		t.Fatal("expected refuse group-readable private key")
	}
	_ = unix.Access
}

func TestPublicKeyIDMustMatchFingerprint(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("fp", now)
	if err != nil {
		t.Fatal(err)
	}
	rec := kp.Record
	rec.KeyID = "ed25519:00000000000000000000000000000000"
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.pub.json")
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKeyRecord(path); err == nil {
		t.Fatal("expected key_id mismatch rejection")
	}
}

func TestEnvelopeJSONRoundTripPreservesPayload(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("rt", now)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"plan_digest": "abc", "host_id": "h1"}
	env, err := SignPayload(kp, PayloadJournal, payload, "h1", now, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	// Compact marshal remains the persistence form. Verification ignores only
	// insignificant JSON whitespace so an indented envelope can still be checked.
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var loaded Envelope
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	trust := TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []PublicKeyRecord{kp.Record}}
	vr := VerifyEnvelope(loaded, PayloadJournal, trust)
	if !vr.Trusted {
		t.Fatalf("compact roundtrip failed: %+v\npayload was %s\nloaded %s", vr, env.Payload, loaded.Payload)
	}
	indented, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var pretty Envelope
	if err := json.Unmarshal(indented, &pretty); err != nil {
		t.Fatal(err)
	}
	if vrPretty := VerifyEnvelope(pretty, PayloadJournal, trust); !vrPretty.Trusted {
		t.Fatalf("indented envelope with unchanged payload must verify: %+v", vrPretty)
	}
	pretty.Payload = json.RawMessage(`{"host_id":"h1","plan_digest":"changed"}`)
	if VerifyEnvelope(pretty, PayloadJournal, trust).Trusted {
		t.Fatal("changed payload bytes must not verify after an indented roundtrip")
	}
}
