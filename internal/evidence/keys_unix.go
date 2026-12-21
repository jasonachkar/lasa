//go:build linux || darwin

package evidence

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

// InitSigningIdentity creates a private 0700 key directory and writes a new
// signing identity using descriptor-pinned exclusive creation. Rotation
// (force=true) never unlinks the active private key until a complete
// replacement identity has been durably staged and validated under lock.
func InitSigningIdentity(dir string, comment string, force bool, now time.Time) (*KeyPair, error) {
	clean, err := ensureKeyDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := storage.OpenState(clean)
	if err != nil {
		return nil, fmt.Errorf("open key state directory: %w", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.LockExclusive(); err != nil {
		return nil, err
	}
	defer func() { _ = st.Unlock() }()

	exists, err := st.FileExists(PrivateKeyFileName)
	if err != nil {
		return nil, err
	}
	if exists && !force {
		return nil, fmt.Errorf("signing identity already exists at %s (pass force to rotate)", filepath.Join(clean, PrivateKeyFileName))
	}

	kp, err := GenerateKeyPair(comment, now)
	if err != nil {
		return nil, err
	}
	if err := validateKeyPairConsistency(kp); err != nil {
		return nil, err
	}
	hexKey := hex.EncodeToString(kp.Private) + "\n"
	pubRaw, err := json.Marshal(kp.Record)
	if err != nil {
		return nil, err
	}

	if !exists {
		if err := st.CreateExclusiveFile(PrivateKeyFileName, []byte(hexKey), 0o600); err != nil {
			return nil, fmt.Errorf("exclusive private key create failed: %w", err)
		}
		if err := st.AtomicFile(PublicKeyFileName, pubRaw); err != nil {
			return nil, fmt.Errorf("public key persistence failed: %w", err)
		}
		if err := st.AtomicFile(ActiveGenerationFile, []byte("1\n")); err != nil {
			return nil, fmt.Errorf("active generation persistence failed: %w", err)
		}
		return kp, nil
	}

	// Rotation: stage complete new identity first; only then activate.
	_ = st.UnlinkRegularFile(PrivateKeyStagingName)
	_ = st.UnlinkRegularFile(PublicKeyStagingName)
	if err := st.CreateExclusiveFile(PrivateKeyStagingName, []byte(hexKey), 0o600); err != nil {
		return nil, fmt.Errorf("stage private key failed: %w", err)
	}
	if err := st.AtomicFile(PublicKeyStagingName, pubRaw); err != nil {
		_ = st.UnlinkRegularFile(PrivateKeyStagingName)
		return nil, fmt.Errorf("stage public key failed: %w", err)
	}
	staged, err := loadKeyPairFromFiles(st, PrivateKeyStagingName, PublicKeyStagingName)
	if err != nil {
		_ = st.UnlinkRegularFile(PrivateKeyStagingName)
		_ = st.UnlinkRegularFile(PublicKeyStagingName)
		return nil, fmt.Errorf("staged signing identity validation failed (active identity preserved): %w", err)
	}
	if err := validateKeyPairConsistency(staged); err != nil {
		_ = st.UnlinkRegularFile(PrivateKeyStagingName)
		_ = st.UnlinkRegularFile(PublicKeyStagingName)
		return nil, fmt.Errorf("staged signing identity inconsistent (active identity preserved): %w", err)
	}

	// Activate: write active private then public via AtomicFile so readers never
	// observe a missing private key. Old active remains until both writes succeed.
	if err := st.AtomicFile(PrivateKeyFileName, []byte(hexKey)); err != nil {
		_ = st.UnlinkRegularFile(PrivateKeyStagingName)
		_ = st.UnlinkRegularFile(PublicKeyStagingName)
		return nil, fmt.Errorf("activate private key failed (active identity preserved if prior write incomplete): %w", err)
	}
	if err := st.AtomicFile(PublicKeyFileName, pubRaw); err != nil {
		return nil, fmt.Errorf("activate public key failed after private activation: %w", err)
	}
	if err := st.AtomicFile(ActiveGenerationFile, []byte("rotated\n")); err != nil {
		return nil, fmt.Errorf("active generation marker failed after key activation: %w", err)
	}
	_ = st.UnlinkRegularFile(PrivateKeyStagingName)
	_ = st.UnlinkRegularFile(PublicKeyStagingName)
	return staged, nil
}

func loadKeyPairFromFiles(st *storage.State, privName, pubName string) (*KeyPair, error) {
	raw, err := st.ReadPrivateFile(privName, maxPrivateKeyBytes, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", privName, err)
	}
	hexKey := strings.TrimSpace(string(raw))
	b, err := hex.DecodeString(hexKey)
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key encoding")
	}
	priv := ed25519.PrivateKey(b)
	seed := priv.Seed()
	derived := ed25519.NewKeyFromSeed(seed)
	if !bytesEqual(derived, priv) {
		return nil, fmt.Errorf("ed25519 private key seed reconstruction mismatch")
	}
	pub := derived.Public().(ed25519.PublicKey)

	pubRaw, err := st.ReadPrivateFile(pubName, maxPublicKeyBytes, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		return nil, fmt.Errorf("read public key %s: %w", pubName, err)
	}
	var rec PublicKeyRecord
	if err := strictDecodeJSONBytes(pubRaw, &rec); err != nil {
		return nil, fmt.Errorf("decode public key record: %w", err)
	}
	if rec.Schema != "lasa.evidence-pubkey/v1" {
		return nil, fmt.Errorf("unsupported public key schema %q", rec.Schema)
	}
	if rec.Algorithm != AlgEd25519 {
		return nil, fmt.Errorf("unsupported public key algorithm %q", rec.Algorithm)
	}
	storedPub, err := decodePublicKeyHex(rec.PublicKey)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(storedPub, pub) {
		return nil, fmt.Errorf("public key record does not match private key")
	}
	wantID := FingerprintPublicKey(pub)
	if rec.KeyID != wantID {
		return nil, fmt.Errorf("public key_id %q does not match fingerprint %s", rec.KeyID, wantID)
	}
	return &KeyPair{Private: priv, Public: pub, Record: rec}, nil
}

// LoadSigningIdentity loads a private key via descriptor-pinned private-file
// reads. It never creates directories or key material and never silently repairs
// inconsistent stored public-key metadata.
func LoadSigningIdentity(dir string) (*KeyPair, error) {
	clean, err := requireExistingKeyDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := storage.OpenExistingState(clean)
	if err != nil {
		return nil, fmt.Errorf("open existing key directory: %w", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.LockExclusive(); err != nil {
		return nil, fmt.Errorf("lock key directory: %w", err)
	}
	defer func() { _ = st.Unlock() }()

	kp, err := loadKeyPairFromFiles(st, PrivateKeyFileName, PublicKeyFileName)
	if err != nil {
		return nil, err
	}
	if err := validateKeyPairConsistency(kp); err != nil {
		return nil, err
	}
	return kp, nil
}

// ExportPublicKey writes the public key record to path (0600) using pathname
// atomic write for operator-supplied export destinations outside key dirs.
func ExportPublicKey(kp *KeyPair, path string) error {
	if kp == nil {
		return fmt.Errorf("signing identity unavailable")
	}
	raw, err := json.Marshal(kp.Record)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, raw, 0o600)
}

// LoadTrustStore loads the trusted-keys store from dir (empty store if absent).
// It never creates directories.
func LoadTrustStore(dir string) (TrustStore, error) {
	clean, err := requireExistingKeyDir(dir)
	if err != nil {
		return TrustStore{}, err
	}
	st, err := storage.OpenExistingState(clean)
	if err != nil {
		return TrustStore{}, err
	}
	defer func() { _ = st.Close() }()
	exists, err := st.FileExists(TrustStoreFileName)
	if err != nil {
		return TrustStore{}, err
	}
	if !exists {
		return TrustStore{Schema: "lasa.evidence-trust-store/v1"}, nil
	}
	raw, err := st.ReadPrivateFile(TrustStoreFileName, maxTrustStoreBytes, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		return TrustStore{}, err
	}
	var ts TrustStore
	if err := json.Unmarshal(raw, &ts); err != nil {
		return TrustStore{}, err
	}
	if ts.Schema != "" && ts.Schema != "lasa.evidence-trust-store/v1" {
		return TrustStore{}, fmt.Errorf("unsupported trust store schema %q", ts.Schema)
	}
	ts.Schema = "lasa.evidence-trust-store/v1"
	return ts, nil
}

// TrustPublicKey adds or updates a public key in the trust store.
func TrustPublicKey(dir string, rec PublicKeyRecord) error {
	if rec.Revoked {
		return fmt.Errorf("cannot trust a revoked public key")
	}
	pub, perr := decodePublicKeyHex(rec.PublicKey)
	if perr != nil {
		return fmt.Errorf("invalid public key record: %w", perr)
	}
	wantID := FingerprintPublicKey(pub)
	if rec.KeyID == "" {
		rec.KeyID = wantID
	} else if rec.KeyID != wantID {
		return fmt.Errorf("public key_id %q does not match fingerprint %s", rec.KeyID, wantID)
	}
	rec.Schema = "lasa.evidence-pubkey/v1"
	rec.Algorithm = AlgEd25519
	clean, err := ensureKeyDir(dir)
	if err != nil {
		return err
	}
	st, err := storage.OpenState(clean)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.LockExclusive(); err != nil {
		return err
	}
	defer func() { _ = st.Unlock() }()

	ts, err := loadTrustStoreState(st)
	if err != nil {
		return err
	}
	found := false
	for i := range ts.Keys {
		if ts.Keys[i].KeyID == rec.KeyID {
			if ts.Keys[i].Revoked {
				return fmt.Errorf("key %q is already revoked in trust store and cannot be silently re-trusted", rec.KeyID)
			}
			ts.Keys[i] = rec
			found = true
			break
		}
	}
	if !found {
		ts.Keys = append(ts.Keys, rec)
	}
	return saveTrustStoreState(st, ts)
}

// RevokeTrustedKey marks a key as revoked in the trust store.
func RevokeTrustedKey(dir string, keyID string, now time.Time) error {
	clean, err := requireExistingKeyDir(dir)
	if err != nil {
		return err
	}
	st, err := storage.OpenExistingState(clean)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.LockExclusive(); err != nil {
		return err
	}
	defer func() { _ = st.Unlock() }()

	ts, err := loadTrustStoreState(st)
	if err != nil {
		return err
	}
	found := false
	for i := range ts.Keys {
		if ts.Keys[i].KeyID == keyID {
			ts.Keys[i].Revoked = true
			ts.Keys[i].RevokedAt = now.UTC()
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("trusted key %q not found", keyID)
	}
	return saveTrustStoreState(st, ts)
}

func loadTrustStoreState(st *storage.State) (TrustStore, error) {
	exists, err := st.FileExists(TrustStoreFileName)
	if err != nil {
		return TrustStore{}, err
	}
	if !exists {
		return TrustStore{Schema: "lasa.evidence-trust-store/v1"}, nil
	}
	raw, err := st.ReadPrivateFile(TrustStoreFileName, maxTrustStoreBytes, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		return TrustStore{}, err
	}
	var ts TrustStore
	if err := json.Unmarshal(raw, &ts); err != nil {
		return TrustStore{}, err
	}
	ts.Schema = "lasa.evidence-trust-store/v1"
	return ts, nil
}

func saveTrustStoreState(st *storage.State, ts TrustStore) error {
	ts.Schema = "lasa.evidence-trust-store/v1"
	raw, err := json.Marshal(ts)
	if err != nil {
		return err
	}
	return st.AtomicFile(TrustStoreFileName, raw)
}

func ensureKeyDir(dir string) (string, error) {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("key directory %q must be absolute", dir)
	}
	// Rely on storage.OpenState (openat/mkdirat with O_NOFOLLOW) rather than
	// os.MkdirAll so intermediate symlinks are never traversed or created through.
	st, err := storage.OpenState(clean)
	if err != nil {
		return "", err
	}
	_ = st.Close()
	return clean, nil
}

func requireExistingKeyDir(dir string) (string, error) {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("key directory %q must be absolute", dir)
	}
	var st unix.Stat_t
	if err := unix.Lstat(clean, &st); err != nil {
		return "", fmt.Errorf("key directory %q unavailable: %w", clean, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return "", fmt.Errorf("key path %q is not a directory", clean)
	}
	if uint32(st.Mode)&0o077 != 0 {
		return "", fmt.Errorf("key directory %q must be mode 0700 (got %04o)", clean, uint32(st.Mode)&0o777)
	}
	if int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("key directory %q must be owned by the calling user", clean)
	}
	return clean, nil
}

func atomicWriteFile(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".lasa-evidence-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
