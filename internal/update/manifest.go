package update

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

const (
	ManifestSchema        = "lasa.release/v1"
	DefaultManifestURL    = "https://lasa.secureobs.com/releases/stable.json"
	DefaultManifestSigURL = "https://lasa.secureobs.com/releases/stable.json.asc"
	MaxManifestBytes      = 1 << 20  // 1 MiB
	MaxArchiveBytes       = 64 << 20 // 64 MiB
)

// ReleaseManifest is the authenticated release metadata document hosted at
// https://lasa.secureobs.com/releases/stable.json and signed with LASA's
// pinned OpenPGP signing key (stable.json.asc).
type ReleaseManifest struct {
	Schema                string             `json:"schema"`
	Version               string             `json:"version"`
	Channel               string             `json:"channel"`
	PublishedAt           time.Time          `json:"published_at"`
	ExpiresAt             *time.Time         `json:"expires_at,omitempty"`
	SourceRevision        string             `json:"source_revision"`
	MinimumUpdaterVersion string             `json:"minimum_updater_version,omitempty"`
	ReleaseNotesURL       string             `json:"release_notes_url"`
	ReleaseSummary        string             `json:"release_summary,omitempty"`
	AttestationRepo       string             `json:"attestation_repo,omitempty"`
	ChecksumsURL          string             `json:"checksums_url,omitempty"`
	ChecksumsSHA256       string             `json:"checksums_sha256,omitempty"`
	Artifacts             []ManifestArtifact `json:"artifacts"`
}

// ManifestArtifact describes one immutable release artifact.
type ManifestArtifact struct {
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Format       string `json:"format"` // tar.gz, deb, rpm, pkg.tar.zst, apk, binary
	URL          string `json:"url"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// ParseAndVerifyManifest verifies the detached OpenPGP signature over raw
// manifest bytes using the pinned keyring, strictly decodes the JSON document,
// and validates every field.
func ParseAndVerifyManifest(raw []byte, armoredSig string, kr *Keyring, now time.Time, allowedHosts []string) (ReleaseManifest, VerifiedSignature, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return ReleaseManifest{}, VerifiedSignature{}, fmt.Errorf("release manifest size %d is out of bounds", len(raw))
	}
	sig, err := kr.VerifyDetached(raw, armoredSig, now)
	if err != nil {
		return ReleaseManifest{}, VerifiedSignature{}, fmt.Errorf("release manifest signature verification failed: %w", err)
	}
	m, err := ParseManifest(raw, now, allowedHosts)
	if err != nil {
		return ReleaseManifest{}, VerifiedSignature{}, err
	}
	return m, sig, nil
}

// ParseManifest strictly decodes and validates a release manifest JSON payload.
// Callers must authenticate the bytes with ParseAndVerifyManifest before
// acting on the manifest.
func ParseManifest(raw []byte, now time.Time, allowedHosts []string) (ReleaseManifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return ReleaseManifest{}, fmt.Errorf("release manifest size %d is out of bounds", len(raw))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m ReleaseManifest
	if err := dec.Decode(&m); err != nil {
		return ReleaseManifest{}, fmt.Errorf("invalid release manifest JSON: %w", err)
	}
	// Reject trailing garbage after the JSON object.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ReleaseManifest{}, fmt.Errorf("trailing data in release manifest JSON")
	}

	if m.Schema != ManifestSchema {
		return ReleaseManifest{}, fmt.Errorf("unsupported release manifest schema %q (expected %s)", m.Schema, ManifestSchema)
	}
	if _, err := ParseStableVersion(m.Version); err != nil {
		return ReleaseManifest{}, fmt.Errorf("invalid manifest version: %w", err)
	}
	if m.Channel != "stable" {
		return ReleaseManifest{}, fmt.Errorf("unsupported release channel %q (expected stable)", m.Channel)
	}
	if m.PublishedAt.IsZero() {
		return ReleaseManifest{}, fmt.Errorf("release manifest missing published_at")
	}
	if m.PublishedAt.After(now.Add(pgpClockSkewFuture)) {
		return ReleaseManifest{}, fmt.Errorf("release manifest published_at %s is in the future", m.PublishedAt.UTC().Format(time.RFC3339))
	}
	if m.ExpiresAt != nil && now.After(*m.ExpiresAt) {
		return ReleaseManifest{}, fmt.Errorf("release manifest expired at %s", m.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if !isHexLen(m.SourceRevision, 40) {
		return ReleaseManifest{}, fmt.Errorf("release manifest has invalid source_revision")
	}
	if m.MinimumUpdaterVersion != "" {
		if _, err := ParseStableVersion(m.MinimumUpdaterVersion); err != nil {
			return ReleaseManifest{}, fmt.Errorf("invalid minimum_updater_version: %w", err)
		}
	}
	if err := validateTrustedURL(m.ReleaseNotesURL, allowedHosts); err != nil {
		return ReleaseManifest{}, fmt.Errorf("invalid release_notes_url: %w", err)
	}
	if m.ChecksumsURL != "" {
		if err := validateTrustedURL(m.ChecksumsURL, allowedHosts); err != nil {
			return ReleaseManifest{}, fmt.Errorf("invalid checksums_url: %w", err)
		}
	}
	if m.ChecksumsSHA256 != "" && !isHexLen(m.ChecksumsSHA256, 64) {
		return ReleaseManifest{}, fmt.Errorf("invalid checksums_sha256")
	}
	if len(m.Artifacts) == 0 || len(m.Artifacts) > 64 {
		return ReleaseManifest{}, fmt.Errorf("release manifest has invalid artifact count %d", len(m.Artifacts))
	}
	seenArtifacts := make(map[string]bool, len(m.Artifacts))
	for i, a := range m.Artifacts {
		if a.OS != "linux" {
			return ReleaseManifest{}, fmt.Errorf("artifact %d has unsupported OS %q", i, a.OS)
		}
		if a.Arch != "amd64" && a.Arch != "arm64" {
			return ReleaseManifest{}, fmt.Errorf("artifact %d has unsupported architecture %q", i, a.Arch)
		}
		key := a.OS + "|" + a.Arch + "|" + a.Format
		if seenArtifacts[key] {
			return ReleaseManifest{}, fmt.Errorf("artifact %d duplicates (%s, %s, %s)", i, a.OS, a.Arch, a.Format)
		}
		seenArtifacts[key] = true
		if a.Size <= 0 || a.Size > MaxArchiveBytes {
			return ReleaseManifest{}, fmt.Errorf("artifact %d has invalid size %d", i, a.Size)
		}
		if !isHexLen(a.SHA256, 64) {
			return ReleaseManifest{}, fmt.Errorf("artifact %d has invalid sha256", i)
		}
		if a.BinarySHA256 != "" && !isHexLen(a.BinarySHA256, 64) {
			return ReleaseManifest{}, fmt.Errorf("artifact %d has invalid binary_sha256", i)
		}
		if err := validateTrustedURL(a.URL, allowedHosts); err != nil {
			return ReleaseManifest{}, fmt.Errorf("artifact %d has untrusted url: %w", i, err)
		}
	}
	return m, nil
}

// FindArtifact locates the matching artifact by OS, architecture, and format.
func (m ReleaseManifest) FindArtifact(goos, goarch, format string) (ManifestArtifact, bool) {
	for _, a := range m.Artifacts {
		if a.OS == goos && a.Arch == goarch && a.Format == format {
			return a, true
		}
	}
	return ManifestArtifact{}, false
}

func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// DefaultAllowedHosts are the HTTPS origins permitted for LASA release metadata
// and immutable release artifacts (including GitHub Release asset CDN redirects).
var DefaultAllowedHosts = []string{
	"lasa.secureobs.com",
	"github.com",
	"objects.githubusercontent.com",
	"release-assets.githubusercontent.com",
	"github-releases.githubusercontent.com",
}

func validateTrustedURL(raw string, allowedHosts []string) error {
	if raw == "" {
		return fmt.Errorf("empty URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("URL scheme %q is not https", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("URL must not include credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("URL missing host")
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("URL port %q is not allowed (expected 443)", port)
	}
	if len(allowedHosts) == 0 {
		allowedHosts = DefaultAllowedHosts
	}
	for _, allowed := range allowedHosts {
		if strings.EqualFold(host, allowed) {
			return nil
		}
	}
	return fmt.Errorf("untrusted host %q", host)
}
