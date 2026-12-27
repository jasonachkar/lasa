package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/deviceprovider"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/storage"
)

const MaxStateBytes = 16 << 20

var (
	ErrConcurrentUpdate = errors.New("fleet state changed, reload it before saving")
	validFleetID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$`)
	validFingerprint    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func validateState(st State) error {
	if st.Schema != StateSchema || st.UpdatedAt.IsZero() || len(st.Devices) > MaxEnrolledAssets || len(st.Drift) > MaxQueueEntries || len(st.Jobs) > MaxQueueEntries || len(st.UsedNonces) > MaxNonceHistory || st.OrganizationScope != "" && !validFleetID.MatchString(st.OrganizationScope) {
		return errors.New("invalid fleet schema, timestamp or record budget")
	}
	seen := make(map[string]bool, len(st.Devices))
	keyIDs := map[string]bool{}
	for _, d := range st.Devices {
		if !st.validSubject(d.AssetID, d.Class, d.Scope) || seen[d.AssetID] || d.CredentialGeneration < 0 || d.CredentialGeneration > 1<<30 || !validFingerprint.MatchString(d.AuthFingerprint) {
			return errors.New("invalid or duplicate fleet enrollment")
		}
		if !d.validControlState() {
			return errors.New("invalid fleet control state")
		}
		seen[d.AssetID] = true
		if d.Status != "enrolled" && d.Status != "revoked" || (d.Status == "revoked") != !d.RevokedAt.IsZero() || d.EnrolledAt.IsZero() || !d.ExpiresAt.IsZero() && !d.ExpiresAt.After(d.EnrolledAt) || !d.RevokedAt.IsZero() && d.RevokedAt.Before(d.EnrolledAt) || len(d.HealthNote) > 512 || len(d.ReportPath) > 4096 || len(d.LastScanID) > 128 {
			return errors.New("inconsistent enrollment state")
		}
		switch d.LastVerdict {
		case "", "PASS", "FAIL", "INCONCLUSIVE":
		default:
			return errors.New("invalid fleet assessment verdict")
		}
		if d.ScheduleEvery != "" {
			every, err := time.ParseDuration(d.ScheduleEvery)
			if err != nil || every < 15*time.Minute || every > 30*24*time.Hour {
				return errors.New("assessment interval must be between 15m and 720h")
			}
		}
		if d.IdentityPublicKey != "" || d.IdentityKeyID != "" {
			pub, err := hex.DecodeString(d.IdentityPublicKey)
			if !hostClass(d.Class) || err != nil || len(pub) != 32 || evidence.FingerprintPublicKey(pub) != d.IdentityKeyID || keyIDs[d.IdentityKeyID] {
				return errors.New("invalid or duplicate enrolled identity key")
			}
			keyIDs[d.IdentityKeyID] = true
		}
		if len(d.ProviderID) > 64 || len(d.Origin) > 512 || len(d.ImportPath) > 4096 || len(d.AllowedCIDRs) > 16 {
			return errors.New("invalid enrolled integration configuration")
		}
		if d.ProviderID != "" || d.Origin != "" || d.ImportPath != "" || d.SiteID != "" || d.CredentialEnv != "" || d.UsernameEnv != "" || d.PrivacyEnv != "" || len(d.AllowedCIDRs) > 0 {
			if err := deviceprovider.ValidateBinding(d.ProviderID, d.Target()); err != nil {
				return errors.New("invalid provider scope in fleet state")
			}
		}
	}
	for _, e := range st.Drift {
		if e.ControlID != "" && !validFleetID.MatchString(e.ControlID) || e.At.IsZero() || !validFleetID.MatchString(e.AssetID) || !validFleetID.MatchString(e.Kind) || len(e.Detail) > 512 {
			return errors.New("invalid fleet audit event")
		}
	}
	if err := st.validateInvitations(); err != nil {
		return err
	}
	if err := st.Settings.Validate(); err != nil {
		return err
	}
	if err := st.validateJobs(seen); err != nil {
		return err
	}
	for _, n := range st.UsedNonces {
		if n == "" || len(n) > 128 {
			return errors.New("invalid fleet nonce")
		}
	}
	return nil
}

func parseState(raw []byte) (State, error) {
	var st State
	if len(raw) > MaxStateBytes || jsonv2.Unmarshal(raw, &st, jsonv2.RejectUnknownMembers(true)) != nil {
		return State{}, errors.New("invalid fleet state JSON or unsupported fields")
	}
	if err := validateState(st); err != nil {
		return State{}, err
	}
	st.revision = sha256.Sum256(raw)
	return st, nil
}

func (st *State) initialized() bool { return st.revision != [sha256.Size]byte{} }

func emptyState() State { return State{Schema: StateSchema, UpdatedAt: time.Now().UTC()} }

func loadFrom(dir *storage.State, name string) (State, error) {
	raw, err := dir.ReadPrivateFile(name, MaxStateBytes, storage.PrivateFilePolicy{MaxModeBits: 0600, RequireOwnerEUID: true})
	if errors.Is(err, fs.ErrNotExist) {
		return emptyState(), nil
	}
	if err != nil {
		return State{}, err
	}
	return parseState(raw)
}

func registryName(path string) (string, error) {
	name := filepath.Base(path)
	if strings.TrimSpace(path) == "" || name == "." || name == ".." || strings.HasPrefix(name, ".state.lock") || strings.HasPrefix(name, ".daemon.lock") || strings.ContainsAny(name, "/\\:\x00") {
		return "", errors.New("invalid fleet state filename")
	}
	return name, nil
}

// Load returns an empty in-memory registry only when the path is absent.
// Querying status never creates a directory or replaces corrupt state.
func Load(path string) (State, error) {
	name, err := registryName(path)
	if err != nil {
		return State{}, err
	}
	dir, err := storage.OpenExistingState(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return emptyState(), nil
	}
	if err != nil {
		return State{}, err
	}
	defer func() { _ = dir.Close() }()
	return loadFrom(dir, name)
}

// Save preserves the original API while rejecting stale read-modify-write cycles.
// A state constructed by the caller can initialize an absent registry only.
func Save(path string, st State) error {
	return Update(context.Background(), path, func(current *State) error {
		if current.revision != st.revision {
			return ErrConcurrentUpdate
		}
		*current = st
		return nil
	})
}

// Update serializes validation, mutation and atomic replacement across processes.
// Callbacks operate only on memory. No external I/O belongs inside the lock.
func Update(ctx context.Context, path string, mutate func(*State) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name, err := registryName(path)
	if err != nil {
		return err
	}
	dir, err := storage.OpenState(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err = dir.LockExclusiveContext(wait); err != nil {
		return fmt.Errorf("waiting for fleet registry: %w", err)
	}
	defer func() { _ = dir.Unlock() }()
	st, err := loadFrom(dir, name)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = mutate(&st); err != nil {
		return err
	}
	if len(st.Drift) > MaxQueueEntries {
		st.Drift = st.Drift[len(st.Drift)-MaxQueueEntries:]
	}
	if st.Schema == "" {
		st.Schema = StateSchema
	}
	st.UpdatedAt = time.Now().UTC()
	if err = validateState(st); err != nil {
		return err
	}
	st.Devices = slices.Clone(st.Devices)
	slices.SortFunc(st.Devices, func(a, b EnrolledDevice) int { return strings.Compare(a.AssetID, b.AssetID) })
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if len(raw) > MaxStateBytes {
		return errors.New("fleet registry exceeds storage limit")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return dir.AtomicFile(name, raw)
}
