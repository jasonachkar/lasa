package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const maxHashFileBytes = 32 << 20

// BaselineEntry captures cryptographic and metadata identity for one file.
type BaselineEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Inode  uint64 `json:"inode"`
	Device uint64 `json:"device"`
	SHA256 string `json:"sha256,omitempty"`
}

// Baseline is a versioned, provenance-tagged integrity reference.
// Never automatically overwritten when unauthorized drift is detected.
type Baseline struct {
	Schema      string                   `json:"schema"` // lasa.fim-baseline/v1
	Version     int                      `json:"version"`
	TrustSource TrustSource              `json:"trust_source"`
	CreatedAt   time.Time                `json:"created_at"`
	Roots       []string                 `json:"roots"`
	Entries     map[string]BaselineEntry `json:"entries"`
}

// DriftItem describes one detected discrepancy during periodic or post-overflow reconciliation.
type DriftItem struct {
	Path             string   `json:"path"`
	Kind             string   `json:"kind"` // added, removed, modified_content, modified_metadata, inode_replaced
	Detail           string   `json:"detail"`
	ImpactedDomains  []string `json:"impacted_domains,omitempty"`
	ImpactedControls []string `json:"impacted_controls,omitempty"`
}

// ReconciliationReport summarizes comparison against a versioned Baseline.
type ReconciliationReport struct {
	ReconciledAt time.Time   `json:"reconciled_at"`
	TrustSource  TrustSource `json:"trust_source"`
	CheckedFiles int         `json:"checked_files"`
	DriftCount   int         `json:"drift_count"`
	Drifts       []DriftItem `json:"drifts,omitempty"`
}

// Checkpoint records bounded state across monitor restarts to detect offline gaps.
type Checkpoint struct {
	Schema       string    `json:"schema"`
	Timestamp    time.Time `json:"timestamp"`
	WatchedPaths []string  `json:"watched_paths"`
	EventCount   int       `json:"event_count"`
	GapDetected  bool      `json:"gap_detected"`
	GapReason    string    `json:"gap_reason,omitempty"`
}

// CaptureBaseline walks roots (without following symlinks) and records file
// metadata + SHA-256 digests under an explicit TrustSource label.
func CaptureBaseline(roots []string, trust TrustSource, maxFiles int) (Baseline, error) {
	if maxFiles <= 0 {
		maxFiles = 4096
	}
	if trust == "" {
		trust = TrustLocalGenerated
	}
	b := Baseline{
		Schema:      "lasa.fim-baseline/v1",
		Version:     1,
		TrustSource: trust,
		CreatedAt:   time.Now().UTC(),
		Roots:       append([]string(nil), roots...),
		Entries:     map[string]BaselineEntry{},
	}
	count := 0
	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		_ = filepath.WalkDir(cleanRoot, func(p string, d os.DirEntry, err error) error {
			if err != nil || count >= maxFiles {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			info, serr := os.Lstat(p)
			if serr != nil || !info.Mode().IsRegular() {
				return nil
			}
			entry := BaselineEntry{
				Path: p,
				Size: info.Size(),
				Mode: uint32(info.Mode().Perm()),
			}
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				entry.UID = st.Uid
				entry.GID = st.Gid
				entry.Inode = st.Ino
				entry.Device = uint64(st.Dev)
			}
			if info.Size() <= maxHashFileBytes {
				if h, herr := sha256File(p); herr == nil {
					entry.SHA256 = h
				}
			}
			b.Entries[p] = entry
			count++
			return nil
		})
	}
	return b, nil
}

// Reconcile compares the current state under base.Roots against an existing
// Baseline without mutating the Baseline.
func Reconcile(base Baseline, maxFiles int) (ReconciliationReport, error) {
	cur, err := CaptureBaseline(base.Roots, TrustCurrentObserved, maxFiles)
	if err != nil {
		return ReconciliationReport{}, err
	}
	rep := ReconciliationReport{
		ReconciledAt: time.Now().UTC(),
		TrustSource:  base.TrustSource,
		CheckedFiles: len(cur.Entries),
	}
	for path, old := range base.Entries {
		now, ok := cur.Entries[path]
		if !ok {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "removed", Detail: "file present in baseline is missing",
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
			continue
		}
		if old.Inode != 0 && now.Inode != 0 && (old.Inode != now.Inode || old.Device != now.Device) {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "inode_replaced",
				Detail:          fmt.Sprintf("inode replaced (%d -> %d)", old.Inode, now.Inode),
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		} else if old.SHA256 != "" && now.SHA256 != "" && old.SHA256 != now.SHA256 {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "modified_content",
				Detail:          fmt.Sprintf("sha256 changed (%s -> %s)", old.SHA256[:12], now.SHA256[:12]),
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		} else if old.Mode != now.Mode || old.UID != now.UID || old.GID != now.GID {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "modified_metadata",
				Detail:          fmt.Sprintf("metadata changed (mode %04o->%04o uid %d->%d gid %d->%d)", old.Mode, now.Mode, old.UID, now.UID, old.GID, now.GID),
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		}
	}
	for path := range cur.Entries {
		if _, ok := base.Entries[path]; !ok {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "added", Detail: "new file absent from baseline",
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		}
	}
	sort.Slice(rep.Drifts, func(i, j int) bool { return rep.Drifts[i].Path < rep.Drifts[j].Path })
	rep.DriftCount = len(rep.Drifts)
	return rep, nil
}

// MapPathToControls maps a changed filesystem path to the affected security
// domains and specific LASA control IDs for targeted event-driven reassessment
// without requiring a full-host rescan on every event.
func MapPathToControls(p string) (domains []string, controls []string) {
	clean := filepath.Clean(p)
	switch {
	case strings.HasPrefix(clean, "/etc/ssh"):
		return []string{"ssh"}, []string{"LASA-SSH-001", "LASA-SSH-002", "LASA-SSH-003", "LASA-SSH-017", "LASA-SSH-018"}
	case strings.HasPrefix(clean, "/etc/sudoers"):
		return []string{"sudo", "filesystem"}, []string{"LASA-SUDO-001", "LASA-SUDO-002", "LASA-FS-003"}
	case clean == "/etc/passwd" || clean == "/etc/shadow" || clean == "/etc/group" || strings.HasPrefix(clean, "/etc/pam.d"):
		return []string{"auth"}, []string{"LASA-AUTH-001", "LASA-AUTH-013"}
	case strings.HasPrefix(clean, "/etc/systemd") || strings.HasPrefix(clean, "/etc/init.d"):
		return []string{"services", "persistence"}, []string{"LASA-SVC-001", "LASA-SVC-010", "LASA-SVC-018"}
	case strings.HasPrefix(clean, "/etc/cron") || strings.HasPrefix(clean, "/var/spool/cron"):
		return []string{"persistence"}, []string{"LASA-PER-001", "LASA-PER-006"}
	case strings.HasPrefix(clean, "/etc/nftables") || strings.HasPrefix(clean, "/etc/iptables") || strings.HasPrefix(clean, "/etc/ufw"):
		return []string{"network"}, []string{"LASA-NET-001", "LASA-NET-014"}
	case strings.HasPrefix(clean, "/var/lib/dpkg") || strings.HasPrefix(clean, "/var/lib/rpm") || strings.HasPrefix(clean, "/lib/apk"):
		return []string{"packages", "integrity"}, []string{"LASA-PKG-004", "LASA-INT-001"}
	case strings.HasPrefix(clean, "/etc/sysctl"):
		return []string{"kernel"}, []string{"LASA-KRN-001", "LASA-KRN-002"}
	case strings.HasPrefix(clean, "/usr/bin") || strings.HasPrefix(clean, "/usr/sbin"):
		return []string{"integrity", "filesystem"}, []string{"LASA-INT-001", "LASA-FS-004"}
	default:
		return []string{"filesystem"}, []string{"LASA-FS-003"}
	}
}

// SaveCheckpoint atomically persists a private (0600) monitoring checkpoint.
func SaveCheckpoint(path string, cp Checkpoint) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadCheckpoint restores a previous monitoring checkpoint for restart recovery.
func LoadCheckpoint(path string) (Checkpoint, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- explicitly configured checkpoint path
	if err != nil {
		return Checkpoint{}, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- baseline root file
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashFileBytes)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
