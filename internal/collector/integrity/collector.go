//go:build linux

package integrity

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root               linux.Reader
	BinaryRoot         linux.Reader // Optional larger-limit reader (16 MiB) for pkg DBs and test fixtures
	RootPath           string       // Real Linux root ("/") for streaming openat2 verification; empty in unit tests
	BaselinePath       string
	MaxPkgEntries      int // default DefaultMaxPkgEntries (128)
	MaxBaselineEntries int // default DefaultMaxBaselineEntries (1024)
	Verifier           FileVerifier
	HostID             string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "integrity",
		Version:  "2",
		Features: []string{"dpkg-md5sums", "rpm-sqlite-sha256", "apk-sha1-sha256", "pacman-mtree-sha256", "aide-detection", "ima", "custom-baseline"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("integrity", "read-only cross-distribution critical binary integrity and FIM posture assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	pkgRoot := c.BinaryRoot
	if pkgRoot == nil {
		pkgRoot = c.Root
	}
	verifier := c.Verifier
	if verifier == nil {
		verifier = LinuxFileVerifier{RootPath: c.RootPath, Fallback: pkgRoot}
	}
	maxPkg := c.MaxPkgEntries
	if maxPkg <= 0 {
		maxPkg = DefaultMaxPkgEntries
	}
	maxBase := c.MaxBaselineEntries
	if maxBase <= 0 {
		maxBase = DefaultMaxBaselineEntries
	}

	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "integrity", state, at))
	}
	factErr := func(key, value, source, code string) {
		o := domain.Fact(c.HostID, key, value, source, "integrity", domain.Unknown, at)
		o.ErrorCode = code
		b.Observations = append(b.Observations, o)
	}

	// 1. Detect FIM tooling (AIDE) and Linux IMA — distinguish NotExist from EACCES!
	b.Coverage.Attempted++
	aideState := domain.Observed
	aideVal := "0"
	for _, p := range []string{"etc/aide/aide.conf", "etc/aide.conf"} {
		_, err := c.Root.Read(p)
		if err == nil {
			aideVal = "1"
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			aideState = domain.Unknown
		}
	}
	if aideState == domain.Observed {
		b.Coverage.Successful++
		fact("fim.aide_configured", aideVal, "/etc/aide/aide.conf", domain.Observed)
	} else {
		b.Coverage.Inconclusive++
		factErr("fim.aide_configured", "", "/etc/aide/aide.conf", "PERMISSION_DENIED")
	}

	b.Coverage.Attempted++
	if _, err := c.Root.Read("sys/kernel/security/ima/runtime_measurements_count"); err == nil {
		b.Coverage.Successful++
		fact("fim.ima_enabled", "1", "/sys/kernel/security/ima", domain.Observed)
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		fact("fim.ima_enabled", "0", "/sys/kernel/security/ima", domain.Observed)
	} else {
		b.Coverage.Inconclusive++
		factErr("fim.ima_enabled", "", "/sys/kernel/security/ima", "PERMISSION_DENIED")
	}

	// 2. Native cross-distribution package integrity verification (dpkg, APK, Pacman, RPM SQLite)
	b.Coverage.Attempted++
	pkgSum := c.runNativePackageIntegrity(ctx, pkgRoot, verifier, maxPkg)
	emitVerifySummary("pkg", pkgSum, fact, factErr, &b)

	// 3. Optional user-supplied integrity baseline manifest (--integrity-baseline)
	if strings.TrimSpace(c.BaselinePath) != "" {
		b.Coverage.Attempted++
		baseSum := verifyCustomBaseline(ctx, c.BaselinePath, verifier, maxBase)
		emitVerifySummary("baseline", baseSum, fact, factErr, &b)
	}

	return b
}

func (c Collector) runNativePackageIntegrity(ctx context.Context, pkgRoot linux.Reader, verifier FileVerifier, maxEntries int) VerifySummary {
	// Detect native package database in read-only order
	if hasAny(c.Root, "var/lib/dpkg/info", "var/lib/dpkg/status", "var/lib/dpkg/info/sudo.md5sums", "var/lib/dpkg/info/passwd.md5sums") {
		return verifyDPKG(ctx, c.Root, verifier, maxEntries)
	}
	if hasFile(pkgRoot, "lib/apk/db/installed") {
		return verifyAPK(ctx, pkgRoot, verifier, maxEntries)
	}
	if hasDir(c.Root, "var/lib/pacman/local") {
		return verifyPacman(ctx, c.Root, verifier, maxEntries)
	}
	if hasDir(c.Root, "usr/lib/sysimage/rpm") || hasDir(c.Root, "var/lib/rpm") ||
		hasFile(c.Root, "usr/lib/sysimage/rpm/rpmdb.sqlite") || hasFile(c.Root, "var/lib/rpm/rpmdb.sqlite") ||
		hasFile(c.Root, "usr/lib/sysimage/rpm/Packages.db") || hasFile(c.Root, "var/lib/rpm/Packages.db") {
		return verifyRPM(ctx, c.RootPath, pkgRoot, verifier, maxEntries)
	}
	return VerifySummary{
		Provider:      "unsupported",
		UnsupportedDB: true,
		Complete:      false,
		Error:         "no supported native package integrity database found",
	}
}

func emitVerifySummary(prefix string, sum VerifySummary, fact func(string, string, string, domain.State), factErr func(string, string, string, string), b *domain.Batch) {
	src := "integrity:" + sum.Provider
	fact("fim."+prefix+"_provider", sum.Provider, src, domain.Observed)
	if sum.Algorithm != "" {
		fact("fim."+prefix+"_algorithm", sum.Algorithm, src, domain.Observed)
	}
	if sum.TrustNote != "" {
		fact("fim."+prefix+"_trust_note", sum.TrustNote, src, domain.Observed)
	}

	if sum.Error != "" && len(sum.Mismatched) == 0 && sum.Verified == 0 {
		b.Coverage.Inconclusive++
		code := "ERROR"
		if sum.UnsupportedDB {
			code = "UNSUPPORTED_BACKEND"
		}
		b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
			Code:        code,
			Component:   "integrity",
			Operation:   "verify_" + prefix,
			Target:      src,
			Cause:       sum.Error,
			Impact:      "file integrity verification could not be completed",
			Remediation: "verify permissions, supported package database format, or manifest syntax",
			Recoverable: true,
		})
		fact("fim."+prefix+"_complete", "false", src, domain.Observed)
		fact("fim."+prefix+"_incomplete_reason", sum.Error, src, domain.Observed)
		factErr("fim."+prefix+"_mismatch_count", "unknown", src, code)
		return
	}

	incompleteReason := ""
	if sum.Complete {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
		incompleteReason = "partial file integrity verification"
		if sum.SkippedBudget > 0 {
			incompleteReason = "entry or byte hashing budget reached before all files were verified"
		} else if len(sum.Unreadable) > 0 {
			incompleteReason = "one or more target files were unreadable"
		} else if len(sum.MetadataChanged) > 0 {
			incompleteReason = "one or more target files changed during hashing"
		} else if len(sum.InvalidEntries) > 0 {
			incompleteReason = "one or more integrity records were invalid"
		} else if sum.Error != "" {
			incompleteReason = sum.Error
		}
		b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
			Code:        "INCOMPLETE_INTEGRITY",
			Component:   "integrity",
			Operation:   "verify_" + prefix,
			Target:      src,
			Cause:       incompleteReason,
			Impact:      "incomplete integrity verification cannot establish a passing integrity verdict",
			Remediation: "run with sufficient privileges or inspect unreadable/skipped paths",
			Recoverable: true,
		})
	}

	totalChecked := sum.Verified + len(sum.Mismatched)
	fact("fim."+prefix+"_complete", strconv.FormatBool(sum.Complete), src, domain.Observed)
	if incompleteReason != "" {
		fact("fim."+prefix+"_incomplete_reason", incompleteReason, src, domain.Observed)
	}
	fact("fim."+prefix+"_verified_count", strconv.Itoa(totalChecked), src, domain.Observed)
	fact("fim."+prefix+"_matched_count", strconv.Itoa(sum.Verified), src, domain.Observed)
	fact("fim."+prefix+"_mismatch_count", strconv.Itoa(len(sum.Mismatched)), src, domain.Observed)
	fact("fim."+prefix+"_missing_count", strconv.Itoa(len(sum.Missing)), src, domain.Observed)
	fact("fim."+prefix+"_unreadable_count", strconv.Itoa(len(sum.Unreadable)), src, domain.Observed)
	fact("fim."+prefix+"_changed_count", strconv.Itoa(len(sum.MetadataChanged)), src, domain.Observed)
	fact("fim."+prefix+"_invalid_count", strconv.Itoa(len(sum.InvalidEntries)), src, domain.Observed)
	fact("fim."+prefix+"_skipped_budget_count", strconv.Itoa(sum.SkippedBudget), src, domain.Observed)
	fact("fim."+prefix+"_perm_mismatch_count", strconv.Itoa(len(sum.PermMismatch)), src, domain.Observed)

	if len(sum.Mismatched) > 0 {
		sort.Strings(sum.Mismatched)
		detail := strings.Join(sum.Mismatched[:min(16, len(sum.Mismatched))], ",")
		fact("fim."+prefix+"_mismatches", detail, src, domain.Observed)
		fact("fim."+prefix+"_mismatch_detail", detail, src, domain.Observed)
	}
	if len(sum.Missing) > 0 {
		sort.Strings(sum.Missing)
		detail := strings.Join(sum.Missing[:min(16, len(sum.Missing))], ",")
		fact("fim."+prefix+"_missing", detail, src, domain.Observed)
		fact("fim."+prefix+"_missing_detail", detail, src, domain.Observed)
	}
	if len(sum.Unreadable) > 0 {
		sort.Strings(sum.Unreadable)
		fact("fim."+prefix+"_unreadable", strings.Join(sum.Unreadable[:min(16, len(sum.Unreadable))], ","), src, domain.Observed)
	}
}

func hasDir(r linux.Reader, rel string) bool {
	if r == nil {
		return false
	}
	_, _, err := r.Names(rel, 1)
	return err == nil
}

func hasFile(r linux.Reader, rel string) bool {
	if r == nil {
		return false
	}
	_, err := r.Read(rel)
	return err == nil
}

func hasAny(r linux.Reader, rels ...string) bool {
	for _, rel := range rels {
		if hasDir(r, rel) || hasFile(r, rel) {
			return true
		}
	}
	return false
}
