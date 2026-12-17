//go:build linux

package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

const (
	PrivateKeyFileName    = "signing.key"
	PublicKeyFileName     = "signing.pub.json"
	PrivateKeyStagingName = "signing.key.staging"
	PublicKeyStagingName  = "signing.pub.json.staging"
	ActiveGenerationFile  = "signing.active"
	TrustStoreFileName    = "trusted_keys.json"
	maxPrivateKeyBytes    = 512
	maxPublicKeyBytes     = 1 << 16
	maxTrustStoreBytes    = 1 << 20
)

// PublicKeyRecord is an exportable Ed25519 public key with a stable fingerprint.
type PublicKeyRecord struct {
	Schema    string    `json:"schema"` // lasa.evidence-pubkey/v1
	KeyID     string    `json:"key_id"`
	Algorithm string    `json:"algorithm"`
	PublicKey string    `json:"public_key"` // hex-encoded 32-byte Ed25519 public key
	CreatedAt time.Time `json:"created_at"`
	Comment   string    `json:"comment,omitempty"`
	Revoked   bool      `json:"revoked,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
}

// TrustStore holds independently configured trusted public keys.
type TrustStore struct {
	Schema string            `json:"schema"` // lasa.evidence-trust-store/v1
	Keys   []PublicKeyRecord `json:"keys"`
}

// KeyPair holds an in-memory Ed25519 signing identity. Private key material must
// never be logged, exported into scan reports, or included in SecureObs output.
type KeyPair struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	Record  PublicKeyRecord
}

// FingerprintPublicKey returns a stable key_id derived from canonical public-key bytes.
func FingerprintPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:16])
}

// GenerateKeyPair creates a new Ed25519 signing identity using crypto/rand.
func GenerateKeyPair(comment string, now time.Time) (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec := PublicKeyRecord{
		Schema:    "lasa.evidence-pubkey/v1",
		KeyID:     FingerprintPublicKey(pub),
		Algorithm: AlgEd25519,
		PublicKey: hex.EncodeToString(pub),
		CreatedAt: now.UTC(),
		Comment:   comment,
	}
	return &KeyPair{Private: priv, Public: pub, Record: rec}, nil
}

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

func validateKeyPairConsistency(kp *KeyPair) error {
	if kp == nil {
		return fmt.Errorf("signing identity unavailable")
	}
	if len(kp.Private) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key size")
	}
	seed := kp.Private.Seed()
	derived := ed25519.NewKeyFromSeed(seed)
	if !bytesEqual(derived, kp.Private) {
		return fmt.Errorf("ed25519 private key seed reconstruction mismatch")
	}
	pub := derived.Public().(ed25519.PublicKey)
	if !bytesEqual(pub, kp.Public) {
		return fmt.Errorf("ed25519 public key does not match private key")
	}
	wantID := FingerprintPublicKey(pub)
	if kp.Record.KeyID != wantID {
		return fmt.Errorf("public key_id %q does not match fingerprint %s", kp.Record.KeyID, wantID)
	}
	if kp.Record.Algorithm != AlgEd25519 {
		return fmt.Errorf("unsupported public key algorithm %q", kp.Record.Algorithm)
	}
	if kp.Record.Schema != "" && kp.Record.Schema != "lasa.evidence-pubkey/v1" {
		return fmt.Errorf("unsupported public key schema %q", kp.Record.Schema)
	}
	storedPub, err := decodePublicKeyHex(kp.Record.PublicKey)
	if err != nil {
		return err
	}
	if !bytesEqual(storedPub, pub) {
		return fmt.Errorf("stored public key bytes do not match private key")
	}
	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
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

func strictDecodeJSONBytes(raw []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing JSON content")
	}
	return nil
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

// LoadPublicKeyRecord loads a public key JSON file with a bounded read.
func LoadPublicKeyRecord(path string) (PublicKeyRecord, error) {
	raw, err := readBoundedPath(path, maxPublicKeyBytes)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	var rec PublicKeyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return PublicKeyRecord{}, err
	}
	if rec.Schema != "" && rec.Schema != "lasa.evidence-pubkey/v1" {
		return PublicKeyRecord{}, fmt.Errorf("unsupported public key schema %q", rec.Schema)
	}
	if rec.Algorithm != "" && rec.Algorithm != AlgEd25519 {
		return PublicKeyRecord{}, fmt.Errorf("unsupported public key algorithm %q", rec.Algorithm)
	}
	pub, err := decodePublicKeyHex(rec.PublicKey)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	wantID := FingerprintPublicKey(pub)
	if rec.KeyID == "" {
		rec.KeyID = wantID
	} else if rec.KeyID != wantID {
		return PublicKeyRecord{}, fmt.Errorf("public key_id %q does not match fingerprint of public key bytes (%s)", rec.KeyID, wantID)
	}
	rec.Algorithm = AlgEd25519
	rec.Schema = "lasa.evidence-pubkey/v1"
	return rec, nil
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

// LookupTrustedKey returns the trust classification for keyID.
func LookupTrustedKey(ts TrustStore, keyID string) (rec PublicKeyRecord, status string) {
	for _, k := range ts.Keys {
		if k.KeyID != keyID {
			continue
		}
		if k.Revoked {
			return k, "revoked"
		}
		return k, "trusted"
	}
	return PublicKeyRecord{}, "unknown"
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
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Lstat(clean, &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", fmt.Errorf("key path %q is not a directory", clean)
	}
	if st.Mode&0o077 != 0 {
		return "", fmt.Errorf("key directory %q must be mode 0700 (got %04o)", clean, st.Mode&0o777)
	}
	if int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("key directory %q must be owned by the calling user", clean)
	}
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
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", fmt.Errorf("key path %q is not a directory", clean)
	}
	if st.Mode&0o077 != 0 {
		return "", fmt.Errorf("key directory %q must be mode 0700 (got %04o)", clean, st.Mode&0o777)
	}
	if int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("key directory %q must be owned by the calling user", clean)
	}
	return clean, nil
}

func decodePublicKeyHex(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key encoding")
	}
	return ed25519.PublicKey(b), nil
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

func readBoundedPath(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied public key / export path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("path %q is not a regular file", path)
	}
	if st.Size > limit {
		return nil, fmt.Errorf("path %q exceeds %d byte cap", path, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("path %q exceeds %d byte cap", path, limit)
	}
	return raw, nil
}
