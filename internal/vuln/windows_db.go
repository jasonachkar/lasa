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

// WindowsDefaultDBPath returns the standard local cache path for the offline
// Windows MSRC advisory database -- a distinct file from DefaultDBPath's
// Linux-ecosystem AdvisoryDB, since WindowsAdvisoryDB is an incompatible
// schema (KB/build-based, not package/ecosystem-based).
func WindowsDefaultDBPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "lasa", "windows-vulndb.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "lasa", "windows-vulndb.json")
	}
	return "/var/cache/lasa/windows-vulndb.json"
}

// LoadWindowsAdvisoryDB reads and parses a local Windows MSRC advisory
// database file, mirroring LoadDBWithTrust's bounded-read and optional
// `.sha256` sidecar verification. A missing file is a plain *PathError, not
// a special case: MatchWindows already degrades a zero-value WindowsAdvisoryDB
// to domain.ControlUnknown, never a fabricated clean result, so callers can
// treat "no database yet" and "database present but stale/invalid" the same
// way -- load, pass whatever you get (or the zero value) to MatchWindows.
func LoadWindowsAdvisoryDB(path string) (WindowsAdvisoryDB, error) {
	if strings.TrimSpace(path) == "" {
		path = WindowsDefaultDBPath()
	}
	path = filepath.Clean(path)
	f, err := os.Open(path) // #nosec G304 -- user-configured or standard local cache path
	if err != nil {
		return WindowsAdvisoryDB{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxDBBytes+1))
	if err != nil {
		return WindowsAdvisoryDB{}, err
	}
	if int64(len(raw)) > maxDBBytes {
		return WindowsAdvisoryDB{}, fmt.Errorf("windows vulnerability database exceeds %d-byte limit", maxDBBytes)
	}

	if sumRaw, serr := os.ReadFile(path + ".sha256"); serr == nil { // #nosec G304 -- companion digest path
		want := strings.Fields(string(sumRaw))
		if len(want) == 0 {
			return WindowsAdvisoryDB{}, fmt.Errorf("invalid empty windows vulnerability database checksum sidecar")
		}
		sum := sha256.Sum256(raw)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(want[0], got) {
			return WindowsAdvisoryDB{}, fmt.Errorf("windows vulnerability database checksum mismatch: expected %s, got %s", want[0], got)
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return WindowsAdvisoryDB{}, fmt.Errorf("read windows vulnerability database checksum sidecar: %w", serr)
	}

	return ParseMSRCAdvisories(raw)
}
