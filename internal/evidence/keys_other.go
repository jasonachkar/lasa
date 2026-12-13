//go:build !linux

package evidence

import (
	"crypto/ed25519"
	"fmt"
	"time"
)

// PublicKeyRecord is an exportable Ed25519 public key with a stable fingerprint.
type PublicKeyRecord struct {
	Schema    string    `json:"schema"`
	KeyID     string    `json:"key_id"`
	Algorithm string    `json:"algorithm"`
	PublicKey string    `json:"public_key"`
	CreatedAt time.Time `json:"created_at"`
	Comment   string    `json:"comment,omitempty"`
	Revoked   bool      `json:"revoked,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
}

// TrustStore holds independently configured trusted public keys.
type TrustStore struct {
	Schema string            `json:"schema"`
	Keys   []PublicKeyRecord `json:"keys"`
}

// KeyPair holds an in-memory Ed25519 signing identity.
type KeyPair struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	Record  PublicKeyRecord
}

func unsupportedEvidenceKeys() error {
	return fmt.Errorf("authenticated local evidence key management is only supported on Linux")
}

func FingerprintPublicKey(pub ed25519.PublicKey) string { return "" }

func GenerateKeyPair(comment string, now time.Time) (*KeyPair, error) {
	return nil, unsupportedEvidenceKeys()
}
func InitSigningIdentity(dir string, comment string, force bool, now time.Time) (*KeyPair, error) {
	return nil, unsupportedEvidenceKeys()
}
func LoadSigningIdentity(dir string) (*KeyPair, error) { return nil, unsupportedEvidenceKeys() }
func ExportPublicKey(kp *KeyPair, path string) error   { return unsupportedEvidenceKeys() }
func LoadPublicKeyRecord(path string) (PublicKeyRecord, error) {
	return PublicKeyRecord{}, unsupportedEvidenceKeys()
}
func LoadTrustStore(dir string) (TrustStore, error) { return TrustStore{}, unsupportedEvidenceKeys() }
func TrustPublicKey(dir string, rec PublicKeyRecord) error {
	return unsupportedEvidenceKeys()
}
func RevokeTrustedKey(dir string, keyID string, now time.Time) error {
	return unsupportedEvidenceKeys()
}
func LookupTrustedKey(ts TrustStore, keyID string) (PublicKeyRecord, string) {
	return PublicKeyRecord{}, "unknown"
}
func decodePublicKeyHex(s string) (ed25519.PublicKey, error) {
	return nil, unsupportedEvidenceKeys()
}
