//go:build !linux && !darwin && !windows

package evidence

import (
	"fmt"
	"time"
)

// InitSigningIdentity requires platform-specific private key storage.
func InitSigningIdentity(dir string, comment string, force bool, now time.Time) (*KeyPair, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED: descriptor-pinned signing key storage is not yet implemented on this OS")
}

// LoadSigningIdentity requires platform-specific private key storage.
func LoadSigningIdentity(dir string) (*KeyPair, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED: descriptor-pinned signing key storage is not yet implemented on this OS")
}

// ExportPublicKey requires platform-specific private key storage.
func ExportPublicKey(kp *KeyPair, path string) error {
	return fmt.Errorf("HOST_UNSUPPORTED: key export requires platform-specific key storage")
}

// LoadTrustStore requires platform-specific trust store storage.
func LoadTrustStore(dir string) (TrustStore, error) {
	return TrustStore{}, fmt.Errorf("HOST_UNSUPPORTED: descriptor-pinned trust store storage is not yet implemented on this OS")
}

// TrustPublicKey requires platform-specific trust store storage.
func TrustPublicKey(dir string, rec PublicKeyRecord) error {
	return fmt.Errorf("HOST_UNSUPPORTED: descriptor-pinned trust store storage is not yet implemented on this OS")
}

// RevokeTrustedKey requires platform-specific trust store storage.
func RevokeTrustedKey(dir string, keyID string, now time.Time) error {
	return fmt.Errorf("HOST_UNSUPPORTED: descriptor-pinned trust store storage is not yet implemented on this OS")
}
