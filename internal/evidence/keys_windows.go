//go:build windows

package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/windows"
)

const dpapiProtectedPrefix = "dpapi-user-v1:"

var (
	modCrypt32             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")
)

// maxDPAPIBytes bounds key material so its length always fits a DATA_BLOB.
const maxDPAPIBytes = 1 << 20

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, fmt.Errorf("refusing to DPAPI-protect empty key material")
	}
	if len(plain) > maxDPAPIBytes {
		return nil, fmt.Errorf("DPAPI input exceeds %d bytes", maxDPAPIBytes)
	}
	in := dataBlob{cbData: uint32(len(plain)), pbData: &plain[0]} // #nosec G115 -- length bounded by maxDPAPIBytes above
	var out dataBlob
	desc, err := windows.UTF16PtrFromString("LASA Ed25519 Signing Key (Current User Scope)")
	if err != nil {
		return nil, err
	}
	// CRYPTPROTECT_UI_FORBIDDEN (0x1) ensures non-interactive CLI/service runs never pop up dialogs.
	// Current-user scope (no CRYPTPROTECT_LOCAL_MACHINE) binds decryption to the creating user principal.
	r1, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		uintptr(unsafe.Pointer(desc)),
		0, 0, 0,
		0x00000001, // CRYPTPROTECT_UI_FORBIDDEN
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", callErr)
	}
	defer func() {
		if out.pbData != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
		}
	}()
	cipher := unsafe.Slice(out.pbData, out.cbData)
	cp := make([]byte, len(cipher))
	copy(cp, cipher)
	return cp, nil
}

func dpapiUnprotect(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, fmt.Errorf("empty DPAPI ciphertext")
	}
	if len(cipher) > maxDPAPIBytes {
		return nil, fmt.Errorf("DPAPI input exceeds %d bytes", maxDPAPIBytes)
	}
	in := dataBlob{cbData: uint32(len(cipher)), pbData: &cipher[0]} // #nosec G115 -- length bounded by maxDPAPIBytes above
	var out dataBlob
	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		0x00000001, // CRYPTPROTECT_UI_FORBIDDEN
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}
	defer func() {
		if out.pbData != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
		}
	}()
	plain := unsafe.Slice(out.pbData, out.cbData)
	cp := make([]byte, len(plain))
	copy(cp, plain)
	return cp, nil
}

// InitSigningIdentity creates a DACL-protected private key directory on Windows
// and stores the Ed25519 private key encrypted under current-user DPAPI scope.
func InitSigningIdentity(dir string, comment string, force bool, now time.Time) (*KeyPair, error) {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("key directory %q must be absolute", dir)
	}
	st, err := storage.OpenState(clean)
	if err != nil {
		return nil, fmt.Errorf("open Windows key state directory: %w", err)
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
	rawHex := []byte(hex.EncodeToString(kp.Private))
	protected, err := dpapiProtect(rawHex)
	for i := range rawHex {
		rawHex[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("protect signing key with Windows DPAPI: %w", err)
	}
	encodedKey := []byte(dpapiProtectedPrefix + base64.StdEncoding.EncodeToString(protected) + "\n")
	pubRaw, err := json.Marshal(kp.Record)
	if err != nil {
		return nil, err
	}

	if !exists {
		if err := st.CreateExclusiveFile(PrivateKeyFileName, encodedKey, 0o600); err != nil {
			return nil, fmt.Errorf("create private key exclusively: %w", err)
		}
		if err := st.AtomicFile(PublicKeyFileName, append(pubRaw, '\n')); err != nil {
			_ = st.UnlinkRegularFile(PrivateKeyFileName)
			return nil, fmt.Errorf("write public key metadata: %w", err)
		}
		return kp, nil
	}

	// Atomic rotation preserving previous identity on any failure.
	if err := st.AtomicFile(PrivateKeyFileName, encodedKey); err != nil {
		return nil, fmt.Errorf("rotate private key atomically: %w", err)
	}
	if err := st.AtomicFile(PublicKeyFileName, append(pubRaw, '\n')); err != nil {
		return nil, fmt.Errorf("update rotated public key metadata: %w", err)
	}
	return kp, nil
}

// LoadSigningIdentity loads and DPAPI-decrypts a signing identity from a
// validated DACL-restricted Windows key directory.
func LoadSigningIdentity(dir string) (*KeyPair, error) {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("key directory %q must be absolute", dir)
	}
	st, err := storage.OpenExistingState(clean)
	if err != nil {
		return nil, fmt.Errorf("open existing Windows key directory: %w", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.LockExclusive(); err != nil {
		return nil, err
	}
	defer func() { _ = st.Unlock() }()

	raw, err := st.ReadPrivateFile(PrivateKeyFileName, 64<<10, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		return nil, fmt.Errorf("read Windows signing key: %w", err)
	}
	content := strings.TrimSpace(string(raw))
	var hexStr string
	if strings.HasPrefix(content, dpapiProtectedPrefix) {
		b64 := strings.TrimPrefix(content, dpapiProtectedPrefix)
		cipher, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decode DPAPI private key blob: %w", err)
		}
		plain, err := dpapiUnprotect(cipher)
		if err != nil {
			return nil, fmt.Errorf("unprotect DPAPI private key: %w", err)
		}
		hexStr = strings.TrimSpace(string(plain))
		for i := range plain {
			plain[i] = 0
		}
	} else {
		return nil, fmt.Errorf("windows private key must be DPAPI-protected (missing %s prefix)", dpapiProtectedPrefix)
	}

	privBytes, err := hex.DecodeString(hexStr)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length")
	}
	priv := ed25519.PrivateKey(privBytes)
	pub := priv.Public().(ed25519.PublicKey)

	pubRaw, err := st.ReadFile(PublicKeyFileName, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read public key metadata: %w", err)
	}
	var rec PublicKeyRecord
	if err := json.Unmarshal(pubRaw, &rec); err != nil {
		return nil, fmt.Errorf("parse public key metadata: %w", err)
	}
	kp := &KeyPair{Private: priv, Public: pub, Record: rec}
	if err := validateKeyPairConsistency(kp); err != nil {
		return nil, err
	}
	return kp, nil
}

// ExportPublicKey writes a public key record atomically with private DACL protection.
func ExportPublicKey(kp *KeyPair, path string) error {
	if kp == nil {
		return fmt.Errorf("nil key pair")
	}
	raw, err := json.MarshalIndent(kp.Record, "", "  ")
	if err != nil {
		return err
	}
	return storage.Atomic(path, append(raw, '\n'))
}

// LoadTrustStore loads trusted_keys.json from a validated Windows trust directory.
func LoadTrustStore(dir string) (TrustStore, error) {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return TrustStore{}, fmt.Errorf("trust store directory %q must be absolute", dir)
	}
	st, err := storage.OpenExistingState(clean)
	if err != nil {
		return TrustStore{}, fmt.Errorf("open Windows trust store: %w", err)
	}
	defer func() { _ = st.Close() }()
	raw, err := st.ReadPrivateFile(TrustStoreFileName, 1<<20, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TrustStore{Schema: "lasa.evidence-trust-store/v1"}, nil
		}
		return TrustStore{}, err
	}
	var ts TrustStore
	if err := json.Unmarshal(raw, &ts); err != nil {
		return TrustStore{}, fmt.Errorf("parse trust store: %w", err)
	}
	if ts.Schema != "lasa.evidence-trust-store/v1" {
		return TrustStore{}, fmt.Errorf("unsupported trust store schema %q", ts.Schema)
	}
	return ts, nil
}

// TrustPublicKey adds a validated public key record to a Windows trust store,
// refusing to silently re-trust any previously revoked key.
func TrustPublicKey(dir string, rec PublicKeyRecord) error {
	pubBytes, err := hex.DecodeString(strings.TrimSpace(rec.PublicKey))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key")
	}
	pub := ed25519.PublicKey(pubBytes)
	if got := FingerprintPublicKey(pub); !strings.EqualFold(got, rec.KeyID) {
		return fmt.Errorf("public key fingerprint mismatch (record=%s computed=%s)", rec.KeyID, got)
	}
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("trust store directory %q must be absolute", dir)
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

	ts := TrustStore{Schema: "lasa.evidence-trust-store/v1"}
	if exists, err := st.FileExists(TrustStoreFileName); err != nil {
		return err
	} else if exists {
		raw, err := st.ReadPrivateFile(TrustStoreFileName, 1<<20, storage.PrivateFilePolicy{
			MaxModeBits:      0o600,
			RequireOwnerEUID: true,
		})
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &ts); err != nil {
			return err
		}
	}
	rec.Revoked = false
	for i := range ts.Keys {
		if strings.EqualFold(ts.Keys[i].KeyID, rec.KeyID) {
			if ts.Keys[i].Revoked {
				return fmt.Errorf("refusing to re-trust revoked key %s", rec.KeyID)
			}
			ts.Keys[i] = rec
			raw, err := json.MarshalIndent(ts, "", "  ")
			if err != nil {
				return err
			}
			return st.AtomicFile(TrustStoreFileName, append(raw, '\n'))
		}
	}
	ts.Keys = append(ts.Keys, rec)
	raw, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return err
	}
	return st.AtomicFile(TrustStoreFileName, append(raw, '\n'))
}

// RevokeTrustedKey marks an existing trusted key as revoked in a Windows trust store.
func RevokeTrustedKey(dir string, keyID string, now time.Time) error {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("trust store directory %q must be absolute", dir)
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

	raw, err := st.ReadPrivateFile(TrustStoreFileName, 1<<20, storage.PrivateFilePolicy{
		MaxModeBits:      0o600,
		RequireOwnerEUID: true,
	})
	if err != nil {
		return err
	}
	var ts TrustStore
	if err := json.Unmarshal(raw, &ts); err != nil {
		return err
	}
	found := false
	for i := range ts.Keys {
		if strings.EqualFold(ts.Keys[i].KeyID, keyID) {
			ts.Keys[i].Revoked = true
			ts.Keys[i].RevokedAt = now.UTC()
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("key %q not found in trust store", keyID)
	}
	out, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return err
	}
	return st.AtomicFile(TrustStoreFileName, append(out, '\n'))
}
