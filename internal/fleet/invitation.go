package fleet

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/storage"
)

const invitationPrefix = "lasa-invite-v1."

var identityPattern = regexp.MustCompile("^ed25519:[a-f0-9]{32}$")

// Invitation is a local, single-use preauthorization. Only the digest survives
// issuance. The submission credential and private signing key remain separate.
type Invitation struct {
	AssetID       string            `json:"asset_id"`
	Class         netsec.AssetClass `json:"class"`
	Scope         string            `json:"scope"`
	IdentityKeyID string            `json:"identity_key_id,omitempty"`
	Fingerprint   string            `json:"fingerprint"`
	CreatedAt     time.Time         `json:"created_at"`
	ExpiresAt     time.Time         `json:"expires_at"`
}

func (st *State) validSubject(asset string, class netsec.AssetClass, scope string) bool {
	return validFleetID.MatchString(asset) && validFleetID.MatchString(scope) && (st.OrganizationScope == "" || scope == st.OrganizationScope) && slices.Contains(netsec.AllAssetClasses, class)
}

func (st *State) validateInvitations() error {
	if len(st.Invitations) > MaxQueueEntries {
		return errors.New("too many outstanding invitations")
	}
	seen := map[string]bool{}
	for _, v := range st.Invitations {
		life := v.ExpiresAt.Sub(v.CreatedAt)
		if !st.validSubject(v.AssetID, v.Class, v.Scope) || seen[v.AssetID] || seen["#"+v.Fingerprint] || !validFingerprint.MatchString(v.Fingerprint) || v.CreatedAt.IsZero() || life < time.Minute || life > 24*time.Hour ||
			hostClass(v.Class) != identityPattern.MatchString(v.IdentityKeyID) || !hostClass(v.Class) && v.IdentityKeyID != "" {
			return errors.New("invalid or duplicate fleet invitation")
		}
		seen[v.AssetID] = true
		seen["#"+v.Fingerprint] = true
	}
	return nil
}

func (st *State) reserve(v Invitation) error {
	if !st.validSubject(v.AssetID, v.Class, v.Scope) {
		return errors.New("invalid invitation subject or authorization scope")
	}
	if d := st.device(v.AssetID); d != nil && (d.active(v.CreatedAt) || d.Class != v.Class || d.Scope != v.Scope) {
		return errors.New("asset already enrolled or identity conflict")
	}
	st.Invitations = slices.DeleteFunc(st.Invitations, func(old Invitation) bool { return !v.CreatedAt.Before(old.ExpiresAt) })
	st.Invitations = append(st.Invitations, v)
	if err := st.validateInvitations(); err != nil {
		return err
	}
	st.Drift = append(st.Drift, DriftEvent{At: v.CreatedAt, AssetID: v.AssetID, Kind: "invitation_issued", Detail: "one-time enrollment authorized"})
	return nil
}

// IssueInvitation creates an owner-only file without replacement. A file left
// behind after a crash cannot be redeemed unless the registry commit succeeded.
func IssueInvitation(ctx context.Context, path, output, asset string, class netsec.AssetClass, scope, keyID string, life time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if life < time.Minute || life > 24*time.Hour || output == "" || filepath.Clean(output) != output {
		return errors.New("supply a new file and an invitation lifetime between 1m and 24h")
	}
	state, err := Load(path)
	if err != nil {
		return err
	}
	if !state.initialized() {
		return errors.New("initialize the registry before issuing invitations")
	}
	name, err := registryName(output)
	if err != nil {
		return err
	}
	secret, err := IssueOneTimeCredential()
	if err != nil {
		return err
	}
	secret = invitationPrefix + secret
	now := time.Now().UTC()
	v := Invitation{AssetID: asset, Class: class, Scope: scope, IdentityKeyID: keyID, Fingerprint: FingerprintCredential(secret), CreatedAt: now, ExpiresAt: now.Add(life)}
	if err = state.reserve(v); err != nil {
		return err
	}
	dir, err := storage.OpenState(filepath.Dir(output))
	if err != nil {
		return errors.New("use a private invitation directory")
	}
	defer func() { _ = dir.Close() }()
	if err = dir.CreateExclusiveFile(name, []byte(secret+"\n"), 0600); err != nil {
		return errors.New("use a new invitation file in a private directory")
	}
	return Update(ctx, path, func(st *State) error {
		if st.revision != state.revision {
			return ErrConcurrentUpdate
		}
		return st.reserve(v)
	})
}

// ReadInvitation pins the file and enforces ownership, mode and size before
// returning the fingerprint. Neither success nor failure prints the secret.
func ReadInvitation(path string) (string, error) {
	dir, err := storage.OpenExistingState(filepath.Dir(path))
	if err != nil {
		return "", errors.New("invitation directory unavailable")
	}
	defer func() { _ = dir.Close() }()
	raw, err := dir.ReadPrivateFile(filepath.Base(path), 128, storage.PrivateFilePolicy{RequireOwnerEUID: true, MaxModeBits: 0600})
	secret := strings.TrimSpace(string(raw))
	if err != nil || len(secret) != len(invitationPrefix)+64 || !strings.HasPrefix(secret, invitationPrefix) {
		return "", errors.New("invalid or unreadable invitation")
	}
	return FingerprintCredential(secret), nil
}

// Register checks any reservation, signing identity and submission credential
// together. Calls from the CLI occur inside one registry transaction.
func (st *State) Register(asset string, class netsec.AssetClass, scope, authToken, schedule string, ttl time.Duration, now time.Time, identity *evidence.PublicKeyRecord, invitation string) error {
	if !slices.Contains(netsec.AllAssetClasses, class) {
		return fmt.Errorf("unknown asset class; choose one of %v", netsec.AllAssetClasses)
	}
	if hostClass(class) != (identity != nil) {
		if identity != nil {
			return errors.New("--identity-key applies only to host classes; devices are assessed through a provider")
		}
		return errors.New("host enrollment requires --identity-key with the host Ed25519 public key")
	}
	keyID := ""
	if identity != nil {
		// Validate the key before consuming the reservation, even for an in-memory caller.
		candidate := State{Devices: []EnrolledDevice{{AssetID: asset, Class: class, Status: "enrolled"}}}
		if err := candidate.BindIdentity(asset, *identity); err != nil {
			return err
		}
		keyID = candidate.Devices[0].IdentityKeyID
		for _, other := range st.Devices {
			if other.IdentityKeyID == keyID {
				return errors.New("a new, unique host signing key is required")
			}
		}
	}
	if err := st.enroll(asset, class, scope, authToken, schedule, ttl, now, keyID, invitation); err != nil {
		return err
	}
	if identity != nil {
		return st.BindIdentity(asset, *identity)
	}
	return nil
}

func (st *State) reservation(asset string, class netsec.AssetClass, scope, keyID, fingerprint string, now time.Time) (int, error) {
	for i, v := range st.Invitations {
		if v.AssetID != asset {
			continue
		}
		if fingerprint == "" && !now.Before(v.ExpiresAt) {
			return i, nil
		}
		if !now.Before(v.CreatedAt) && now.Before(v.ExpiresAt) && class == v.Class && scope == v.Scope && keyID == v.IdentityKeyID &&
			subtle.ConstantTimeCompare([]byte(fingerprint), []byte(v.Fingerprint)) == 1 {
			return i, nil
		}
		return -1, errors.New("a current invitation matching this asset, scope and identity is required")
	}
	if fingerprint != "" {
		return -1, errors.New("invitation unavailable or already used")
	}
	return -1, nil
}
