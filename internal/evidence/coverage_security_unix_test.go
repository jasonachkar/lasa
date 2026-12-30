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
)

func TestSecurityLinuxKeyDirAndIdentityTamperPaths(t *testing.T) {
	now := time.Date(2026, 7, 3, 12, 0, 0, 0, time.UTC)

	// Non-absolute paths rejected everywhere.
	if _, err := InitSigningIdentity("relative/keydir", "rel", false, now); err == nil {
		t.Fatal("expected relative dir rejected in InitSigningIdentity")
	}
	if _, err := LoadSigningIdentity("relative/keydir"); err == nil {
		t.Fatal("expected relative dir rejected in LoadSigningIdentity")
	}
	if _, err := LoadTrustStore("relative/keydir"); err == nil {
		t.Fatal("expected relative dir rejected in LoadTrustStore")
	}
	if err := RevokeTrustedKey("relative/keydir", "ed25519:abc", now); err == nil {
		t.Fatal("expected relative dir rejected in RevokeTrustedKey")
	}

	// Nonexistent directory rejected without creating it.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := LoadSigningIdentity(missingDir); err == nil {
		t.Fatal("expected nonexistent dir error in LoadSigningIdentity")
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatal("LoadSigningIdentity must never create missing directories")
	}
	if _, err := LoadTrustStore(missingDir); err == nil {
		t.Fatal("expected nonexistent dir error in LoadTrustStore")
	}
	if err := RevokeTrustedKey(missingDir, "ed25519:abc", now); err == nil {
		t.Fatal("expected nonexistent dir error in RevokeTrustedKey")
	}

	// Regular file passed as key directory rejected.
	regFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(regFile); err == nil {
		t.Fatal("expected non-directory error in LoadSigningIdentity")
	}

	// Non-0700 directory rejected by requireExistingKeyDir.
	wideDir := t.TempDir()
	if err := os.Chmod(wideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(wideDir); err == nil {
		t.Fatal("expected non-0700 dir error in LoadSigningIdentity")
	}

	// Helper to create a clean 0700 initialized identity dir.
	newInitDir := func(t *testing.T) (string, *KeyPair) {
		t.Helper()
		d := t.TempDir()
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
		kp, err := InitSigningIdentity(d, "init", false, now)
		if err != nil {
			t.Fatal(err)
		}
		return d, kp
	}

	// Corrupt private key hex.
	d1, _ := newInitDir(t)
	if err := os.WriteFile(filepath.Join(d1, PrivateKeyFileName), []byte("not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d1); err == nil {
		t.Fatal("expected invalid private key encoding error")
	}

	// Corrupted private key bytes (seed reconstruction mismatch).
	d2, kp2 := newInitDir(t)
	corruptPriv := append(ed25519.PrivateKey(nil), kp2.Private...)
	corruptPriv[len(corruptPriv)-1] ^= 0x01
	if err := os.WriteFile(filepath.Join(d2, PrivateKeyFileName), []byte(hex.EncodeToString(corruptPriv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d2); err == nil {
		t.Fatal("expected seed reconstruction mismatch error")
	}

	// Missing public key file.
	d3, _ := newInitDir(t)
	if err := os.Remove(filepath.Join(d3, PublicKeyFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d3); err == nil {
		t.Fatal("expected missing public key file error")
	}

	// Malformed JSON / unknown field in public key file.
	d4, _ := newInitDir(t)
	if err := os.WriteFile(filepath.Join(d4, PublicKeyFileName), []byte(`{"extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d4); err == nil {
		t.Fatal("expected strict decode error for unknown field in public key file")
	}

	// Unsupported schema in public key file.
	d5, kp5 := newInitDir(t)
	rec5 := kp5.Record
	rec5.Schema = "lasa.evidence-pubkey/v99"
	raw5, _ := json.Marshal(rec5)
	if err := os.WriteFile(filepath.Join(d5, PublicKeyFileName), raw5, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d5); err == nil {
		t.Fatal("expected unsupported schema error on LoadSigningIdentity")
	}

	// Unsupported algorithm in public key file.
	d6, kp6 := newInitDir(t)
	rec6 := kp6.Record
	rec6.Algorithm = "rsa"
	raw6, _ := json.Marshal(rec6)
	if err := os.WriteFile(filepath.Join(d6, PublicKeyFileName), raw6, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d6); err == nil {
		t.Fatal("expected unsupported algorithm error on LoadSigningIdentity")
	}

	// Corrupted public_key hex in public key file.
	d7, kp7 := newInitDir(t)
	rec7 := kp7.Record
	rec7.PublicKey = "bad-hex"
	raw7, _ := json.Marshal(rec7)
	if err := os.WriteFile(filepath.Join(d7, PublicKeyFileName), raw7, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d7); err == nil {
		t.Fatal("expected invalid public_key hex error on LoadSigningIdentity")
	}

	// Matching public_key bytes but mismatched key_id in public key file.
	d8, kp8 := newInitDir(t)
	rec8 := kp8.Record
	rec8.KeyID = "ed25519:00000000000000000000000000000000"
	raw8, _ := json.Marshal(rec8)
	if err := os.WriteFile(filepath.Join(d8, PublicKeyFileName), raw8, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(d8); err == nil {
		t.Fatal("expected key_id mismatch error on LoadSigningIdentity")
	}
}

func TestSecurityLinuxExportAndTrustStoreLifecycle(t *testing.T) {
	now := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)

	// ExportPublicKey error paths.
	if err := ExportPublicKey(nil, filepath.Join(t.TempDir(), "out.json")); err == nil {
		t.Fatal("expected error exporting nil KeyPair")
	}
	kp1, err := GenerateKeyPair("k1", now)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := GenerateKeyPair("k2", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ExportPublicKey(kp1, filepath.Join(t.TempDir(), "no-such-dir", "out.json")); err == nil {
		t.Fatal("expected error exporting into missing directory")
	}
	// Destination is an existing directory -> atomicWriteFile rename fails and cleans up temp file.
	destDir := t.TempDir()
	if err := ExportPublicKey(kp1, destDir); err == nil {
		t.Fatal("expected error exporting over existing directory")
	}

	// Trust store on empty valid 0700 dir returns empty v1 trust store.
	storeDir := t.TempDir()
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	emptyTS, err := LoadTrustStore(storeDir)
	if err != nil || emptyTS.Schema != "lasa.evidence-trust-store/v1" || len(emptyTS.Keys) != 0 {
		t.Fatalf("expected empty trust store, got %+v err=%v", emptyTS, err)
	}

	// TrustPublicKey validation errors.
	revRec := kp1.Record
	revRec.Revoked = true
	if err := TrustPublicKey(storeDir, revRec); err == nil {
		t.Fatal("expected error trusting an already revoked record")
	}
	badPub := kp1.Record
	badPub.PublicKey = "bad"
	if err := TrustPublicKey(storeDir, badPub); err == nil {
		t.Fatal("expected error trusting invalid public key hex")
	}
	otherFP := kp2.Record.KeyID
	badID := kp1.Record
	badID.KeyID = otherFP
	if err := TrustPublicKey(storeDir, badID); err == nil {
		t.Fatal("expected error trusting mismatched key_id")
	}
	if err := TrustPublicKey("relative/store", kp1.Record); err == nil {
		t.Fatal("expected error trusting into relative dir")
	}

	// Trust key with omitted KeyID -> auto-derived.
	autoIDRec := kp1.Record
	autoIDRec.KeyID = ""
	if err := TrustPublicKey(storeDir, autoIDRec); err != nil {
		t.Fatalf("TrustPublicKey with omitted key_id failed: %v", err)
	}
	// Update existing non-revoked key comment.
	updatedRec := kp1.Record
	updatedRec.Comment = "updated-comment"
	if err := TrustPublicKey(storeDir, updatedRec); err != nil {
		t.Fatalf("TrustPublicKey update existing failed: %v", err)
	}
	// Add second key.
	if err := TrustPublicKey(storeDir, kp2.Record); err != nil {
		t.Fatalf("TrustPublicKey second key failed: %v", err)
	}
	// Revoking unknown key returns error.
	if err := RevokeTrustedKey(storeDir, "ed25519:ffffffffffffffffffffffffffffffff", now); err == nil {
		t.Fatal("expected error revoking unknown key")
	}
	// Revoke first key, then ensure it CANNOT be silently re-trusted!
	if err := RevokeTrustedKey(storeDir, kp1.Record.KeyID, now); err != nil {
		t.Fatalf("RevokeTrustedKey failed: %v", err)
	}
	if err := TrustPublicKey(storeDir, kp1.Record); err == nil {
		t.Fatal("revoked key MUST NOT be silently re-trusted")
	}

	// Corrupted trust store JSON rejected on LoadTrustStore, TrustPublicKey, and RevokeTrustedKey.
	tsPath := filepath.Join(storeDir, TrustStoreFileName)
	if err := os.WriteFile(tsPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustStore(storeDir); err == nil {
		t.Fatal("expected error loading corrupted trust store")
	}
	if err := TrustPublicKey(storeDir, kp2.Record); err == nil {
		t.Fatal("expected error updating corrupted trust store")
	}
	if err := RevokeTrustedKey(storeDir, kp2.Record.KeyID, now); err == nil {
		t.Fatal("expected error revoking in corrupted trust store")
	}

	// Unsupported trust store schema rejected.
	if err := os.WriteFile(tsPath, []byte(`{"schema":"lasa.evidence-trust-store/v99","keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustStore(storeDir); err == nil {
		t.Fatal("expected error for unsupported trust store schema")
	}

	// Group-readable trust store file rejected.
	if err := os.WriteFile(tsPath, []byte(`{"schema":"lasa.evidence-trust-store/v1","keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tsPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustStore(storeDir); err == nil {
		t.Fatal("expected error for group-readable trust store file")
	}
}
