package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// AppleDefaultDBPath returns the standard local cache path for the offline
// Apple security-release advisory database -- a distinct file from
// DefaultDBPath's Linux-ecosystem AdvisoryDB and from WindowsDefaultDBPath's
// MSRC database, since AppleAdvisoryDB is its own incompatible schema
// (macOS version/build-train based).
func AppleDefaultDBPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "lasa", "apple-vulndb.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "lasa", "apple-vulndb.json")
	}
	return "/var/cache/lasa/apple-vulndb.json"
}

// LoadAppleAdvisoryDB reads and parses a local Apple advisory database file,
// mirroring LoadWindowsAdvisoryDB's bounded-read and optional `.sha256`
// sidecar verification. A missing file is a plain *PathError: MatchMacOS
// already degrades a zero-value AppleAdvisoryDB to domain.ControlUnknown,
// never a fabricated clean result, so callers can pass whatever they get
// (or the zero value, on any load error) straight to MatchMacOS.
func LoadAppleAdvisoryDB(path string) (AppleAdvisoryDB, error) {
	if strings.TrimSpace(path) == "" {
		path = AppleDefaultDBPath()
	}
	path = filepath.Clean(path)
	f, err := os.Open(path) // #nosec G304 -- user-configured or standard local cache path
	if err != nil {
		return AppleAdvisoryDB{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxDBBytes+1))
	if err != nil {
		return AppleAdvisoryDB{}, err
	}
	if int64(len(raw)) > maxDBBytes {
		return AppleAdvisoryDB{}, fmt.Errorf("apple vulnerability database exceeds %d-byte limit", maxDBBytes)
	}

	if sumRaw, serr := os.ReadFile(path + ".sha256"); serr == nil { // #nosec G304 -- companion digest path
		want := strings.Fields(string(sumRaw))
		if len(want) == 0 {
			return AppleAdvisoryDB{}, fmt.Errorf("invalid empty apple vulnerability database checksum sidecar")
		}
		sum := sha256.Sum256(raw)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(want[0], got) {
			return AppleAdvisoryDB{}, fmt.Errorf("apple vulnerability database checksum mismatch: expected %s, got %s", want[0], got)
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return AppleAdvisoryDB{}, fmt.Errorf("read apple vulnerability database checksum sidecar: %w", serr)
	}

	return ParseAppleAdvisories(raw)
}
