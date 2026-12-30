//go:build linux

// Package integrity implements bounded, streaming, cross-distribution read-only
// package integrity verification (dpkg, RPM SQLite, Alpine APK, Arch Pacman)
// and hardened custom integrity baseline verification without subprocesses.
package integrity

import (
	"context"
	"crypto/md5"  // #nosec G501 -- required solely to match legacy Debian dpkg md5sums records
	"crypto/sha1" // #nosec G505 -- required solely to match Alpine APK v2 Q1 SHA-1 records
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const (
	DefaultMaxPkgEntries      = 512
	DefaultMaxBaselineEntries = 1024
	MaxManifestBytes          = 4 << 20   // 4 MiB pre-read manifest limit
	MaxSingleFileHashBytes    = 64 << 20  // 64 MiB per-file streaming cap
	MaxTotalHashBytes         = 256 << 20 // 256 MiB total bytes hashed cap
	hashChunkSize             = 64 << 10
)

// FileExpectation describes one expected file entry from a package database or
// custom integrity manifest.
type FileExpectation struct {
	Path       string // normalized absolute path, e.g. "/usr/bin/sudo"
	Package    string // owning package name (empty for custom baselines)
	Algorithm  string // "sha256", "sha512", "sha1", "md5"
	DigestHex  string // lowercase hex digest
	IsSymlink  bool
	LinkTarget string
	CheckMode  bool
	ModePerm   os.FileMode
	CheckUID   bool
	UID        uint32
}

// VerifySummary records complete, non-conflated integrity verification accounting.
// Complete is true ONLY when every expected entry was verified without errors,
// unreadable files, mid-hash file changes, budget exhaustion, or cancellation.
type VerifySummary struct {
	Provider        string
	Algorithm       string
	TrustNote       string
	UnsupportedDB   bool
	Verified        int
	Mismatched      []string
	Missing         []string
	Unreadable      []string
	MetadataChanged []string
	PermMismatch    []string
	UnsupportedAlg  []string
	InvalidEntries  []string
	SkippedBudget   int
	BytesHashed     int64
	Complete        bool
	Error           string
}

// HashBudget tracks global entry and byte hashing limits across a collector run.
type HashBudget struct {
	MaxEntries    int
	MaxTotalBytes int64
	MaxFileBytes  int64
	EntriesUsed   int
	BytesUsed     int64
}

func newBudget(maxEntries int) *HashBudget {
	return &HashBudget{
		MaxEntries:    maxEntries,
		MaxTotalBytes: MaxTotalHashBytes,
		MaxFileBytes:  MaxSingleFileHashBytes,
	}
}

// FileVerifier abstracts streaming, TOCTOU-checked file hashing over a real
// Linux root (via openat2 O_NOFOLLOW) or an in-memory test fixture.
type FileVerifier interface {
	Verify(ctx context.Context, exp FileExpectation, budget *HashBudget) verifyOutcome
}

type verifyOutcome struct {
	Status string // "match", "mismatch", "missing", "unreadable", "changed", "perm_mismatch", "unsupported_alg", "budget", "cancelled"
	Detail string
	Hashed int64
}

// LinuxFileVerifier hashes files beneath RootPath using linux.OpenRegular
// (openat2 RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) with streaming reads and
// pre/post fstat TOCTOU detection.
type LinuxFileVerifier struct {
	RootPath string
	Fallback linux.Reader // used only when RootPath == "" (in-memory unit tests)
}

func (v LinuxFileVerifier) Verify(ctx context.Context, exp FileExpectation, budget *HashBudget) verifyOutcome {
	if ctx.Err() != nil {
		return verifyOutcome{Status: "cancelled", Detail: ctx.Err().Error()}
	}
	if budget != nil && budget.MaxEntries > 0 && budget.EntriesUsed >= budget.MaxEntries {
		return verifyOutcome{Status: "budget", Detail: "entry budget exhausted"}
	}
	h, err := newHasher(exp.Algorithm)
	if err != nil {
		return verifyOutcome{Status: "unsupported_alg", Detail: exp.Path + "(" + exp.Algorithm + ")"}
	}

	rel := strings.TrimPrefix(filepath.Clean(exp.Path), "/")
	if rel == "" || rel == "." || strings.HasPrefix(rel, "..") {
		return verifyOutcome{Status: "unreadable", Detail: exp.Path + "(invalid path)"}
	}

	// Symlink verification path (metadata target check only)
	if exp.IsSymlink {
		if v.RootPath != "" {
			got, lerr := (linux.FS{Root: v.RootPath}).Readlink(rel)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					return verifyOutcome{Status: "missing", Detail: exp.Path}
				}
				return verifyOutcome{Status: "unreadable", Detail: exp.Path}
			}
			if budget != nil {
				budget.EntriesUsed++
			}
			if exp.LinkTarget != "" && got != exp.LinkTarget {
				return verifyOutcome{Status: "mismatch", Detail: fmt.Sprintf("%s(link=%s want=%s)", exp.Path, got, exp.LinkTarget)}
			}
			return verifyOutcome{Status: "match"}
		}
		if v.Fallback != nil {
			got, lerr := v.Fallback.Readlink(rel)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					return verifyOutcome{Status: "missing", Detail: exp.Path}
				}
				return verifyOutcome{Status: "unreadable", Detail: exp.Path}
			}
			if budget != nil {
				budget.EntriesUsed++
			}
			if exp.LinkTarget != "" && got != exp.LinkTarget {
				return verifyOutcome{Status: "mismatch", Detail: fmt.Sprintf("%s(link=%s want=%s)", exp.Path, got, exp.LinkTarget)}
			}
			return verifyOutcome{Status: "match"}
		}
		return verifyOutcome{Status: "unreadable", Detail: exp.Path}
	}

	// Streaming real-filesystem verification with openat2 + pre/post fstat TOCTOU detection.
	// Canonicalizes only official top-level FHS usrmerge symlinks (/bin -> usr/bin, etc.)
	// while still enforcing RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS on every file itself.
	if v.RootPath != "" {
		openRel := resolveUsrMergeRel(v.RootPath, rel)
		f, oerr := linux.OpenRegular(v.RootPath, openRel)
		if oerr != nil {
			if errors.Is(oerr, os.ErrNotExist) {
				return verifyOutcome{Status: "missing", Detail: exp.Path}
			}
			return verifyOutcome{Status: "unreadable", Detail: fmt.Sprintf("%s(%v)", exp.Path, oerr)}
		}
		defer f.Close()

		stBefore, serr := f.Stat()
		if serr != nil {
			return verifyOutcome{Status: "unreadable", Detail: exp.Path}
		}
		if !stBefore.Mode().IsRegular() {
			return verifyOutcome{Status: "unreadable", Detail: exp.Path + "(not regular file)"}
		}
		if budget != nil {
			if budget.MaxFileBytes > 0 && stBefore.Size() > budget.MaxFileBytes {
				return verifyOutcome{Status: "budget", Detail: exp.Path + "(exceeds per-file byte limit)"}
			}
			if budget.MaxTotalBytes > 0 && budget.BytesUsed+stBefore.Size() > budget.MaxTotalBytes {
				return verifyOutcome{Status: "budget", Detail: exp.Path + "(exceeds total byte budget)"}
			}
		}

		// Optional metadata checks (owner / mode)
		if exp.CheckMode && stBefore.Mode().Perm() != exp.ModePerm {
			// Continue hashing too so digest tamper takes priority, but record perm drift
		}

		var hashed int64
		buf := make([]byte, hashChunkSize)
		for {
			if ctx.Err() != nil {
				return verifyOutcome{Status: "cancelled", Detail: ctx.Err().Error()}
			}
			n, rerr := f.Read(buf)
			if n > 0 {
				hashed += int64(n)
				if budget != nil && budget.MaxFileBytes > 0 && hashed > budget.MaxFileBytes {
					return verifyOutcome{Status: "budget", Detail: exp.Path + "(file grew past limit)"}
				}
				if budget != nil && budget.MaxTotalBytes > 0 && budget.BytesUsed+hashed > budget.MaxTotalBytes {
					return verifyOutcome{Status: "budget", Detail: exp.Path + "(total byte budget reached)"}
				}
				_, _ = h.Write(buf[:n])
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return verifyOutcome{Status: "unreadable", Detail: exp.Path}
			}
		}

		stAfter, aerr := f.Stat()
		if aerr != nil || fileChangedDuringRead(stBefore, stAfter) {
			return verifyOutcome{Status: "changed", Detail: exp.Path + "(modified during hashing)"}
		}
		if budget != nil {
			budget.EntriesUsed++
			budget.BytesUsed += hashed
		}

		gotHex := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(gotHex, strings.TrimSpace(exp.DigestHex)) {
			return verifyOutcome{Status: "mismatch", Detail: exp.Path, Hashed: hashed}
		}
		if exp.CheckMode && stBefore.Mode().Perm() != exp.ModePerm {
			return verifyOutcome{Status: "perm_mismatch", Detail: fmt.Sprintf("%s(mode=%04o want=%04o)", exp.Path, stBefore.Mode().Perm(), exp.ModePerm), Hashed: hashed}
		}
		if exp.CheckUID {
			if st, ok := stBefore.Sys().(*syscall.Stat_t); ok && st.Uid != exp.UID {
				return verifyOutcome{Status: "perm_mismatch", Detail: fmt.Sprintf("%s(uid=%d want=%d)", exp.Path, st.Uid, exp.UID), Hashed: hashed}
			}
		}
		return verifyOutcome{Status: "match", Hashed: hashed}
	}

	// In-memory reader fallback for unit tests
	if v.Fallback == nil {
		return verifyOutcome{Status: "unreadable", Detail: exp.Path}
	}
	data, rerr := v.Fallback.Read(rel)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return verifyOutcome{Status: "missing", Detail: exp.Path}
		}
		return verifyOutcome{Status: "unreadable", Detail: exp.Path}
	}
	n := int64(len(data))
	if budget != nil {
		if budget.MaxFileBytes > 0 && n > budget.MaxFileBytes {
			return verifyOutcome{Status: "budget", Detail: exp.Path}
		}
		if budget.MaxTotalBytes > 0 && budget.BytesUsed+n > budget.MaxTotalBytes {
			return verifyOutcome{Status: "budget", Detail: exp.Path}
		}
		budget.EntriesUsed++
		budget.BytesUsed += n
	}
	_, _ = h.Write(data)
	gotHex := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotHex, strings.TrimSpace(exp.DigestHex)) {
		return verifyOutcome{Status: "mismatch", Detail: exp.Path, Hashed: n}
	}
	return verifyOutcome{Status: "match", Hashed: n}
}

func resolveUsrMergeRel(rootPath, rel string) string {
	for _, top := range []string{"bin", "sbin", "lib", "lib64"} {
		prefix := top + "/"
		if !strings.HasPrefix(rel, prefix) {
			continue
		}
		target, err := os.Readlink(filepath.Join(rootPath, top))
		if err != nil {
			return rel
		}
		clean := strings.TrimPrefix(filepath.ToSlash(target), "/")
		if clean == "usr/"+top {
			return "usr/" + rel
		}
		return rel
	}
	return rel
}

func fileChangedDuringRead(before, after os.FileInfo) bool {
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return true
	}
	sb, okB := before.Sys().(*syscall.Stat_t)
	sa, okA := after.Sys().(*syscall.Stat_t)
	if okB && okA && (sb.Ino != sa.Ino || sb.Dev != sa.Dev) {
		return true
	}
	return false
}

func newHasher(alg string) (hash.Hash, error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "sha256":
		return sha256.New(), nil
	case "sha512":
		return sha512.New(), nil
	case "sha1":
		return sha1.New(), nil // #nosec G401 -- required solely to match Alpine APK v2 Q1 SHA-1 metadata
	case "md5":
		return md5.New(), nil // #nosec G401 -- required solely to match Debian dpkg md5sums metadata
	default:
		return nil, fmt.Errorf("unsupported digest algorithm %q", alg)
	}
}

func expectedHexLen(alg string) int {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "sha256":
		return 64
	case "sha512":
		return 128
	case "sha1":
		return 40
	case "md5":
		return 32
	default:
		return 0
	}
}

func isPrivilegedRelPath(rel string) bool {
	rel = strings.TrimPrefix(rel, "/")
	if slices.Contains(strings.Split(rel, "/"), "..") {
		return false
	}
	prefixes := []string{
		"usr/bin/", "usr/sbin/", "bin/", "sbin/",
		"usr/lib/openssh/", "usr/libexec/", "usr/lib/systemd/",
		"lib/x86_64-linux-gnu/security/", "lib/aarch64-linux-gnu/security/",
		"usr/lib/x86_64-linux-gnu/security/", "usr/lib/aarch64-linux-gnu/security/",
		"usr/lib64/security/", "lib/security/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	// Dynamic loader binaries
	if strings.Contains(rel, "ld-linux") || strings.Contains(rel, "ld-musl") {
		return true
	}
	return false
}

func applyOutcome(sum *VerifySummary, out verifyOutcome) {
	sum.BytesHashed += out.Hashed
	switch out.Status {
	case "match":
		sum.Verified++
	case "mismatch":
		sum.Mismatched = append(sum.Mismatched, out.Detail)
	case "missing":
		sum.Missing = append(sum.Missing, out.Detail)
	case "unreadable":
		sum.Unreadable = append(sum.Unreadable, out.Detail)
	case "changed":
		sum.MetadataChanged = append(sum.MetadataChanged, out.Detail)
	case "perm_mismatch":
		sum.PermMismatch = append(sum.PermMismatch, out.Detail)
	case "unsupported_alg":
		sum.UnsupportedAlg = append(sum.UnsupportedAlg, out.Detail)
	case "budget":
		sum.SkippedBudget++
	case "cancelled":
		sum.Error = out.Detail
	}
}

func finalizeSummary(sum *VerifySummary) {
	sum.Complete = !sum.UnsupportedDB &&
		sum.Error == "" &&
		len(sum.Unreadable) == 0 &&
		len(sum.MetadataChanged) == 0 &&
		len(sum.UnsupportedAlg) == 0 &&
		len(sum.InvalidEntries) == 0 &&
		sum.SkippedBudget == 0 &&
		(sum.Verified+len(sum.Mismatched)+len(sum.Missing)+len(sum.PermMismatch)) > 0
}
