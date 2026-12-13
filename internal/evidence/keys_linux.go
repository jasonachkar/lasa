//go:build linux

package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	PrivateKeyFileName = "signing.key"
	PublicKeyFileName  = "signing.pub.json"
	TrustStoreFileName = "trusted_keys.json"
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
// signing identity. Refuses to overwrite an existing private key unless force.
func InitSigningIdentity(dir string, comment string, force bool, now time.Time) (*KeyPair, error) {
	clean, err := prepareKeyDir(dir)
	if err != nil {
		return nil, err
	}
	privPath := filepath.Join(clean, PrivateKeyFileName)
	if _, err := os.Lstat(privPath); err == nil && !force {
		return nil, fmt.Errorf("signing identity already exists at %s (pass force to rotate)", privPath)
	} else if err == nil && force {
		var st unix.Stat_t
		if lerr := unix.Lstat(privPath, &st); lerr == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return nil, fmt.Errorf("refusing to overwrite private key path that is a symlink: %s", privPath)
		}
	}
	kp, err := GenerateKeyPair(comment, now)
	if err != nil {
		return nil, err
	}
	if err := writePrivateKeyFile(privPath, kp.Private); err != nil {
		return nil, err
	}
	pubRaw, err := json.MarshalIndent(kp.Record, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(filepath.Join(clean, PublicKeyFileName), pubRaw, 0o600); err != nil {
		return nil, err
	}
	return kp, nil
}

// LoadSigningIdentity loads a private key from a 0600 regular file owned by the caller.
func LoadSigningIdentity(dir string) (*KeyPair, error) {
	clean, err := prepareKeyDir(dir)
	if err != nil {
		return nil, err
	}
	privPath := filepath.Join(clean, PrivateKeyFileName)
	priv, err := readPrivateKeyFile(privPath)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	rec := PublicKeyRecord{
		Schema:    "lasa.evidence-pubkey/v1",
		KeyID:     FingerprintPublicKey(pub),
		Algorithm: AlgEd25519,
		PublicKey: hex.EncodeToString(pub),
	}
	if raw, rerr := os.ReadFile(filepath.Join(clean, PublicKeyFileName)); rerr == nil {
		var stored PublicKeyRecord
		if json.Unmarshal(raw, &stored) == nil && stored.KeyID != "" {
			rec = stored
		}
	}
	return &KeyPair{Private: priv, Public: pub, Record: rec}, nil
}

// ExportPublicKey writes the public key record to path (0600).
func ExportPublicKey(kp *KeyPair, path string) error {
	if kp == nil {
		return fmt.Errorf("signing identity unavailable")
	}
	raw, err := json.MarshalIndent(kp.Record, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, raw, 0o600)
}

// LoadPublicKeyRecord loads a public key JSON file.
func LoadPublicKeyRecord(path string) (PublicKeyRecord, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied public key path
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
func LoadTrustStore(dir string) (TrustStore, error) {
	clean, err := prepareKeyDir(dir)
	if err != nil {
		return TrustStore{}, err
	}
	path := filepath.Join(clean, TrustStoreFileName)
	raw, err := os.ReadFile(path) // #nosec G304 -- local trust store
	if err != nil {
		if os.IsNotExist(err) {
			return TrustStore{Schema: "lasa.evidence-trust-store/v1"}, nil
		}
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
	ts, err := LoadTrustStore(dir)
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
	return saveTrustStore(dir, ts)
}

// RevokeTrustedKey marks a key as revoked in the trust store.
func RevokeTrustedKey(dir string, keyID string, now time.Time) error {
	ts, err := LoadTrustStore(dir)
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
	return saveTrustStore(dir, ts)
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

func saveTrustStore(dir string, ts TrustStore) error {
	clean, err := prepareKeyDir(dir)
	if err != nil {
		return err
	}
	ts.Schema = "lasa.evidence-trust-store/v1"
	raw, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(clean, TrustStoreFileName), raw, 0o600)
}

func prepareKeyDir(dir string) (string, error) {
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

func writePrivateKeyFile(path string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid private key size")
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write private key through symlink %s", path)
	}
	hexKey := hex.EncodeToString(priv)
	return atomicWriteFile(path, []byte(hexKey+"\n"), 0o600)
}

func readPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil, fmt.Errorf("refusing to load private key through symlink %s", path)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("private key path %q is not a regular file", path)
	}
	if st.Mode&0o177 != 0 {
		return nil, fmt.Errorf("private key file %q must be mode 0600 (got %04o)", path, st.Mode&0o777)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("private key file %q must be owned by the calling user", path)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- validated private key path
	if err != nil {
		return nil, err
	}
	hexKey := strings.TrimSpace(string(raw))
	b, err := hex.DecodeString(hexKey)
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key encoding")
	}
	return ed25519.PrivateKey(b), nil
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
