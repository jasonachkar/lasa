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
	"strings"
	"time"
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

// ParsePublicKeyRecord validates and decodes a public key JSON record.
func ParsePublicKeyRecord(raw []byte) (PublicKeyRecord, error) {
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

// LoadPublicKeyRecord loads a public key JSON file with a bounded regular-file read.
func LoadPublicKeyRecord(path string) (PublicKeyRecord, error) {
	raw, err := readBoundedRegularFile(path, maxPublicKeyBytes)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	return ParsePublicKeyRecord(raw)
}

// LookupTrustedKey returns the trust classification for keyID.
func LookupTrustedKey(ts TrustStore, keyID string) (rec PublicKeyRecord, status string) {
	for _, k := range ts.Keys {
		if k.KeyID != keyID {
			continue
		}
		if status != "" {
			// A second record must never shadow a revocation by file order.
			return PublicKeyRecord{}, "ambiguous"
		}
		rec, status = k, "trusted"
		if k.Revoked || !k.RevokedAt.IsZero() {
			status = "revoked"
		}
	}
	if status == "" {
		status = "unknown"
	}
	return rec, status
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

func strictDecodeJSONBytes(raw []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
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

func decodePublicKeyHex(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key encoding")
	}
	return ed25519.PublicKey(b), nil
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied public key path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", path)
	}
	if fi.Size() > limit {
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
