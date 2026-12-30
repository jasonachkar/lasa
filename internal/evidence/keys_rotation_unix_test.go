//go:build linux || darwin

package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/storage"
)

func TestAtomicKeyRotationPreservesUsableIdentity(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	orig, err := InitSigningIdentity(dir, "orig", false, now)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSigningIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Record.KeyID != orig.Record.KeyID {
		t.Fatalf("loaded key_id %s != orig %s", loaded.Record.KeyID, orig.Record.KeyID)
	}

	rotated, err := InitSigningIdentity(dir, "rotated", true, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Record.KeyID == orig.Record.KeyID {
		t.Fatal("expected new key id after rotation")
	}
	loaded2, err := LoadSigningIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded2.Record.KeyID != rotated.Record.KeyID {
		t.Fatalf("after rotation loaded %s != rotated %s", loaded2.Record.KeyID, rotated.Record.KeyID)
	}
	if _, err := os.Stat(filepath.Join(dir, PrivateKeyStagingName)); !os.IsNotExist(err) {
		t.Fatalf("staging private key should be cleaned up: %v", err)
	}
}

func TestLoadSigningIdentityRejectsInconsistentPublicKey(t *testing.T) {
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InitSigningIdentity(dir, "ok", false, now); err != nil {
		t.Fatal(err)
	}
	st, err := storage.OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	other, err := GenerateKeyPair("other", now)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := json.Marshal(other.Record)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AtomicFile(PublicKeyFileName, pubRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningIdentity(dir); err == nil {
		t.Fatal("expected inconsistent public key rejection")
	}
}
