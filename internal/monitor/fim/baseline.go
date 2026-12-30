package fim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxHashFileBytes  = 32 << 20
	maxCheckpointSize = 4 << 20
)

// BaselineEntry captures cryptographic and metadata identity for one file.
// Partial digests are NEVER presented as complete SHA-256 hashes.
type BaselineEntry struct {
	Path                string `json:"path"`
	Size                int64  `json:"size"`
	Mode                uint32 `json:"mode"`
	UID                 uint32 `json:"uid"`
	GID                 uint32 `json:"gid"`
	Inode               uint64 `json:"inode"`
	Device              uint64 `json:"device"`
	SHA256              string `json:"sha256,omitempty"`
	DigestSkippedReason string `json:"digest_skipped_reason,omitempty"`
}

// Baseline is a versioned, provenance-tagged integrity reference with explicit
// completeness tracking. Never automatically overwritten on drift.
type Baseline struct {
	Schema       string                   `json:"schema"` // lasa.fim-baseline/v1
	Version      int                      `json:"version"`
	TrustSource  TrustSource              `json:"trust_source"`
	CreatedAt    time.Time                `json:"created_at"`
	Roots        []string                 `json:"roots"`
	Complete     bool                     `json:"complete"`
	Truncated    bool                     `json:"truncated,omitempty"`
	OmittedFiles int                      `json:"omitted_files,omitempty"`
	Errors       []string                 `json:"errors,omitempty"`
	Entries      map[string]BaselineEntry `json:"entries"`
}

// DriftItem describes one detected discrepancy or uncertainty during reconciliation.
type DriftItem struct {
	Path             string   `json:"path"`
	Kind             string   `json:"kind"` // added, confirmed_removed, inaccessible_unknown, enumeration_incomplete_unknown, modified_content, modified_metadata, inode_replaced, integrity_unknown
	Detail           string   `json:"detail"`
	ImpactedDomains  []string `json:"impacted_domains,omitempty"`
	ImpactedControls []string `json:"impacted_controls,omitempty"`
}

// ReconciliationReport summarizes comparison against a versioned Baseline while
// distinguishing confirmed removal from inaccessibility or incomplete enumeration.
type ReconciliationReport struct {
	ReconciledAt time.Time   `json:"reconciled_at"`
	TrustSource  TrustSource `json:"trust_source"`
	Complete     bool        `json:"complete"`
	CheckedFiles int         `json:"checked_files"`
	DriftCount   int         `json:"drift_count"`
	Drifts       []DriftItem `json:"drifts,omitempty"`
	Errors       []string    `json:"errors,omitempty"`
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

// CaptureBaseline walks roots without following symlinks, tracks completeness,
// errors, and file-budget exhaustion explicitly, and never produces a partial
// SHA-256 hash disguised as a full digest.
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
		Complete:    true,
		Entries:     map[string]BaselineEntry{},
	}
	count := 0
	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		_ = filepath.WalkDir(cleanRoot, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				b.Complete = false
				b.Errors = append(b.Errors, fmt.Sprintf("%s: %v", p, err))
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if count >= maxFiles {
				b.Complete = false
				b.Truncated = true
				b.OmittedFiles++
				return nil
			}
			info, serr := os.Lstat(p)
			if serr != nil {
				b.Complete = false
				b.Errors = append(b.Errors, fmt.Sprintf("%s: %v", p, serr))
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			entry := BaselineEntry{
				Path: p,
				Size: info.Size(),
				Mode: uint32(info.Mode().Perm()),
			}
			fillBaselineStat(info, &entry)
			if info.Size() > maxHashFileBytes {
				entry.DigestSkippedReason = "exceeds_max_hash_bytes"
			} else {
				h, herr := sha256RegularNoFollow(p)
				if herr != nil {
					b.Complete = false
					b.Errors = append(b.Errors, fmt.Sprintf("hash %s: %v", p, herr))
					entry.DigestSkippedReason = "read_error"
				} else {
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
// Baseline without mutating the Baseline. Explicitly distinguishes confirmed
// deletion (ENOENT) from permission denial or budget-exhausted incomplete enumeration.
func Reconcile(base Baseline, maxFiles int) (ReconciliationReport, error) {
	if base.Schema != "" && base.Schema != "lasa.fim-baseline/v1" {
		return ReconciliationReport{}, fmt.Errorf("unsupported baseline schema %q", base.Schema)
	}
	cur, err := CaptureBaseline(base.Roots, TrustCurrentObserved, maxFiles)
	if err != nil {
		return ReconciliationReport{}, err
	}
	rep := ReconciliationReport{
		ReconciledAt: time.Now().UTC(),
		TrustSource:  base.TrustSource,
		Complete:     cur.Complete && base.Complete,
		CheckedFiles: len(cur.Entries),
		Errors:       append([]string(nil), cur.Errors...),
	}
	for path, old := range base.Entries {
		now, ok := cur.Entries[path]
		if !ok {
			doms, ctrls := MapPathToControls(path)
			info, lerr := os.Lstat(path)
			switch {
			case errors.Is(lerr, os.ErrNotExist):
				rep.Drifts = append(rep.Drifts, DriftItem{
					Path: path, Kind: "confirmed_removed", Detail: "file positively confirmed absent (ENOENT)",
					ImpactedDomains: doms, ImpactedControls: ctrls,
				})
			case errors.Is(lerr, os.ErrPermission):
				rep.Complete = false
				rep.Drifts = append(rep.Drifts, DriftItem{
					Path: path, Kind: "inaccessible_unknown", Detail: "permission denied verifying baseline entry",
					ImpactedDomains: doms, ImpactedControls: ctrls,
				})
			case !cur.Complete:
				rep.Complete = false
				rep.Drifts = append(rep.Drifts, DriftItem{
					Path: path, Kind: "enumeration_incomplete_unknown", Detail: "enumeration budget exhausted or incomplete; absence not established",
					ImpactedDomains: doms, ImpactedControls: ctrls,
				})
			default:
				rep.Complete = false
				detail := fmt.Sprintf("unable to reconcile entry (%v)", lerr)
				if lerr == nil && info != nil && !info.Mode().IsRegular() {
					detail = fmt.Sprintf("baseline regular file replaced by non-regular entry (%s)", info.Mode().Type())
				}
				rep.Drifts = append(rep.Drifts, DriftItem{
					Path: path, Kind: "integrity_unknown", Detail: detail,
					ImpactedDomains: doms, ImpactedControls: ctrls,
				})
			}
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
				Detail:          fmt.Sprintf("sha256 changed (%s -> %s)", shortDigest(old.SHA256), shortDigest(now.SHA256)),
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		} else if old.Size != now.Size {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "modified_content",
				Detail:          fmt.Sprintf("file size changed (%d -> %d bytes)", old.Size, now.Size),
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		} else if old.Mode != now.Mode || old.UID != now.UID || old.GID != now.GID {
			doms, ctrls := MapPathToControls(path)
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "modified_metadata",
				Detail:          fmt.Sprintf("metadata changed (mode %04o->%04o uid %d->%d gid %d->%d)", old.Mode, now.Mode, old.UID, now.UID, old.GID, now.GID),
				ImpactedDomains: doms, ImpactedControls: ctrls,
			})
		} else if old.SHA256 == "" || now.SHA256 == "" {
			rep.Complete = false
			doms, ctrls := MapPathToControls(path)
			reason := now.DigestSkippedReason
			if reason == "" {
				reason = old.DigestSkippedReason
			}
			if reason == "" {
				reason = "digest_unavailable"
			}
			rep.Drifts = append(rep.Drifts, DriftItem{
				Path: path, Kind: "integrity_unknown",
				Detail:          fmt.Sprintf("content digest unavailable (%s); unmodified content cannot be confirmed", reason),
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

func shortDigest(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// ReassessmentResult summarizes one bounded opt-in post-session targeted
// filesystem security reassessment (strictly read-only; never auto-remediates
// and never substitutes for a full authentication/network/service scan).
type ReassessmentResult struct {
	TriggeredAt        time.Time `json:"triggered_at"`
	Scope              string    `json:"scope,omitempty"`
	EventCount         int       `json:"event_count"`
	Domains            []string  `json:"domains"`
	Controls           []string  `json:"controls"`
	EvaluatedIDs       []string  `json:"evaluated_control_ids,omitempty"`
	FailedIDs          []string  `json:"failed_control_ids,omitempty"`
	UnknownIDs         []string  `json:"unknown_control_ids,omitempty"`
	UnassessedControls []string  `json:"unassessed_control_ids,omitempty"`
	AssessedPaths      int       `json:"assessed_paths,omitempty"`
	TruncatedPaths     bool      `json:"truncated_paths,omitempty"`
	OmittedPaths       int       `json:"omitted_paths,omitempty"`
	RejectedOutOfScope int       `json:"rejected_out_of_scope_paths,omitempty"`
	Cancelled          bool      `json:"cancelled,omitempty"`
	BudgetExhausted    bool      `json:"budget_exhausted,omitempty"`
	Error              string    `json:"error,omitempty"`
	Limitations        []string  `json:"limitations,omitempty"`
	Detail             string    `json:"detail,omitempty"`
}

// IsWithinAuthorizedRoots returns true iff target equals or lies lexically
// beneath one of the cleaned authorized roots.
func IsWithinAuthorizedRoots(target string, roots []string) bool {
	if strings.TrimSpace(target) == "" || len(roots) == 0 {
		return false
	}
	cleanTarget := filepath.Clean(target)
	for _, r := range roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		cleanRoot := filepath.Clean(r)
		if cleanRoot == string(os.PathSeparator) {
			if strings.HasPrefix(cleanTarget, string(os.PathSeparator)) {
				return true
			}
			continue
		}
		if cleanTarget == cleanRoot || strings.HasPrefix(cleanTarget, cleanRoot+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// IsFilesystemReassessableControl reports whether controlID can be meaningfully
// reevaluated from filesystem-only post-session reassessment evidence.
// Non-filesystem domains (auth, ssh, sudo, network, services, kernel, packages)
// require full multi-collector scanning and are reported as unassessed.
func IsFilesystemReassessableControl(controlID string) bool {
	return strings.HasPrefix(controlID, "LASA-FS-")
}

// ReassessFunc is invoked with coalesced affected domains and controls under a
// bounded timeout budget to re-evaluate impacted security controls.
type ReassessFunc func(ctx context.Context, domains, controls []string) (string, error)

// ScheduleReassessment coalesces events into a deduplicated set of affected
// security domains and controls and runs fn within budget (strictly read-only),
// preserving cancellation, timeout budget exhaustion, and callback errors.
func ScheduleReassessment(ctx context.Context, events []Event, budget time.Duration, fn ReassessFunc) (ReassessmentResult, error) {
	domSet := map[string]bool{}
	ctrlSet := map[string]bool{}
	for _, ev := range events {
		doms, ctrls := ev.ImpactedDomains, ev.ImpactedControls
		if len(doms) == 0 && len(ctrls) == 0 {
			doms, ctrls = MapPathToControls(ev.Path)
		}
		for _, d := range doms {
			domSet[d] = true
		}
		for _, c := range ctrls {
			ctrlSet[c] = true
		}
	}
	res := ReassessmentResult{
		TriggeredAt: time.Now().UTC(),
		Scope:       "filesystem_only_targeted_post_session",
		EventCount:  len(events),
	}
	for d := range domSet {
		res.Domains = append(res.Domains, d)
	}
	for c := range ctrlSet {
		res.Controls = append(res.Controls, c)
	}
	sort.Strings(res.Domains)
	sort.Strings(res.Controls)
	if len(events) == 0 || fn == nil {
		return res, nil
	}
	if budget <= 0 {
		budget = 10 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	detail, err := fn(rctx, res.Domains, res.Controls)
	res.Detail = detail
	if errors.Is(rctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		res.BudgetExhausted = true
	}
	if errors.Is(rctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		res.Cancelled = true
	}
	if err != nil {
		res.Error = err.Error()
	}
	return res, err
}

// hasDirPrefix reports whether clean equals dir or lies lexically beneath it.
func hasDirPrefix(clean, dir string) bool {
	return clean == dir || strings.HasPrefix(clean, dir+"/")
}

// MapPathToControls maps a changed filesystem path to the affected security
// domains and specific LASA control IDs for targeted event-driven reassessment.
func MapPathToControls(p string) (domains []string, controls []string) {
	clean := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	if hasDirPrefix(clean, "/private/etc") {
		clean = strings.TrimPrefix(clean, "/private")
	}
	switch {
	case hasDirPrefix(clean, "/etc/ssh"):
		return []string{"ssh"}, []string{"LASA-SSH-001", "LASA-SSH-002", "LASA-SSH-003", "LASA-SSH-009", "LASA-SSH-018"}
	case clean == "/etc/sudoers" || hasDirPrefix(clean, "/etc/sudoers.d"):
		return []string{"sudo", "filesystem"}, []string{"LASA-SUDO-001", "LASA-SUDO-002", "LASA-FS-002", "LASA-FS-003"}
	case clean == "/etc/passwd" || clean == "/etc/shadow" || clean == "/etc/group" || hasDirPrefix(clean, "/etc/pam.d"):
		return []string{"auth"}, []string{"LASA-AUTH-001", "LASA-AUTH-013"}
	case hasDirPrefix(clean, "/etc/systemd") || hasDirPrefix(clean, "/etc/init.d"):
		return []string{"services", "persistence"}, []string{"LASA-SVC-001", "LASA-SVC-005", "LASA-SVC-018"}
	case clean == "/etc/crontab" || clean == "/etc/cron.allow" || clean == "/etc/cron.deny" ||
		hasDirPrefix(clean, "/etc/cron.d") || hasDirPrefix(clean, "/etc/cron.hourly") ||
		hasDirPrefix(clean, "/etc/cron.daily") || hasDirPrefix(clean, "/etc/cron.weekly") ||
		hasDirPrefix(clean, "/etc/cron.monthly") || hasDirPrefix(clean, "/var/spool/cron"):
		return []string{"persistence"}, []string{"LASA-PER-001", "LASA-PER-006"}
	case clean == "/etc/nftables.conf" || hasDirPrefix(clean, "/etc/nftables") ||
		clean == "/etc/iptables.rules" || hasDirPrefix(clean, "/etc/iptables") ||
		hasDirPrefix(clean, "/etc/ufw"):
		return []string{"network"}, []string{"LASA-NET-001", "LASA-NET-014"}
	case hasDirPrefix(clean, "/var/lib/dpkg") || hasDirPrefix(clean, "/var/lib/rpm") || hasDirPrefix(clean, "/lib/apk"):
		return []string{"packages", "integrity"}, []string{"LASA-PKG-004", "LASA-INT-001"}
	case clean == "/etc/sysctl.conf" || hasDirPrefix(clean, "/etc/sysctl.d"):
		return []string{"kernel"}, []string{"LASA-KRN-001", "LASA-KRN-002"}
	case hasDirPrefix(clean, "/usr/bin") || hasDirPrefix(clean, "/usr/sbin"):
		return []string{"integrity", "filesystem"}, []string{"LASA-INT-001", "LASA-FS-004"}
	default:
		return []string{"filesystem"}, []string{"LASA-FS-002", "LASA-FS-003"}
	}
}

// SaveCheckpoint atomically persists a private (0600) monitoring checkpoint
// using an exclusive unpredictable temp file + fsync + atomic rename.
func SaveCheckpoint(path string, cp Checkpoint) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fim-cp-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadCheckpoint restores and validates a bounded previous monitoring checkpoint.
func LoadCheckpoint(path string) (Checkpoint, error) {
	f, err := os.Open(path) // #nosec G304 -- explicitly configured checkpoint path
	if err != nil {
		return Checkpoint{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Checkpoint{}, err
	}
	if !fi.Mode().IsRegular() {
		return Checkpoint{}, fmt.Errorf("checkpoint path %q is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointSize+1))
	if err != nil {
		return Checkpoint{}, err
	}
	if len(raw) > maxCheckpointSize {
		return Checkpoint{}, fmt.Errorf("checkpoint exceeds %d byte cap", maxCheckpointSize)
	}
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return Checkpoint{}, err
	}
	if cp.Schema != "lasa.fim-checkpoint/v1" {
		return Checkpoint{}, fmt.Errorf("unsupported checkpoint schema %q", cp.Schema)
	}
	return cp, nil
}

// sha256RegularNoFollow opens a regular file without following symlinks and
// refuses to return a partial digest if the file grew beyond maxHashFileBytes.
func sha256RegularNoFollow(p string) (string, error) {
	f, err := openRegularNoFollow(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashFileBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxHashFileBytes {
		return "", fmt.Errorf("file grew beyond %d byte hash limit during read (partial digest rejected)", maxHashFileBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
