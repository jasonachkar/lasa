// Package integrity performs bounded, read-only integrity checks on critical
// privileged binaries using native package digest databases (dpkg md5sums) and
// optional user-supplied SHA-256 baseline files, plus detection of AIDE/IMA.
package integrity

import (
	"context"
	"crypto/md5" // #nosec G501 -- used solely to verify native Debian/Ubuntu /var/lib/dpkg/info/*.md5sums integrity records
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// BaselineFile represents an optional user-supplied SHA-256 file integrity
// baseline passed via --integrity-baseline.
type BaselineFile struct {
	Files map[string]string `json:"files"` // absolute path -> lowercase hex sha256
}

type Collector struct {
	Root         linux.Reader
	BinaryRoot   linux.Reader // Optional reader with larger byte cap (16 MiB) for hashing critical binaries
	BaselinePath string
	HostID       string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "integrity",
		Version:  "1",
		Features: []string{"dpkg-md5sums", "aide-detection", "ima", "custom-baseline"},
	}
}

// criticalDpkgPackages is a bounded allowlist of high-value authentication and
// privilege-elevation packages verified against native dpkg checksums.
var criticalDpkgPackages = []string{
	"sudo",
	"openssh-server",
	"login",
	"passwd",
	"base-files",
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("integrity", "read-only critical binary integrity and FIM posture assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	binRoot := c.BinaryRoot
	if binRoot == nil {
		binRoot = c.Root
	}
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "integrity", state, at))
	}

	// 1. Detect FIM tooling (AIDE) and Linux IMA
	aideInstalled := false
	for _, p := range []string{"etc/aide/aide.conf", "etc/aide.conf"} {
		if _, err := c.Root.Read(p); err == nil {
			aideInstalled = true
			break
		}
	}
	fact("fim.aide_configured", bool01(aideInstalled), "/etc/aide/aide.conf", domain.Observed)

	imaEnabled := false
	if _, err := c.Root.Read("sys/kernel/security/ima/runtime_measurements_count"); err == nil {
		imaEnabled = true
	}
	fact("fim.ima_enabled", bool01(imaEnabled), "/sys/kernel/security/ima", domain.Observed)

	// 2. Verify allowlisted critical privileged binaries against /var/lib/dpkg/info/<pkg>.md5sums
	checked := 0
	mismatched := []string{}
	for _, pkg := range criticalDpkgPackages {
		if ctx.Err() != nil {
			break
		}
		var raw []byte
		var err error
		for _, cand := range []string{
			"var/lib/dpkg/info/" + pkg + ".md5sums",
			"var/lib/dpkg/info/" + pkg + ":amd64.md5sums",
			"var/lib/dpkg/info/" + pkg + ":arm64.md5sums",
		} {
			if raw, err = c.Root.Read(cand); err == nil {
				break
			}
		}
		if err != nil {
			continue
		}
		b.Coverage.Attempted++
		b.Coverage.Successful++
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			wantHex := strings.ToLower(fields[0])
			rel := strings.TrimPrefix(fields[1], "/")
			// Only hash critical executables (usr/bin/, usr/sbin/, bin/, sbin/) to keep scans fast & bounded.
			if !isCriticalBinRel(rel) {
				continue
			}
			data, rerr := binRoot.Read(rel)
			if rerr != nil {
				continue
			}
			checked++
			sum := md5.Sum(data) // #nosec G401 -- matching Debian dpkg md5sums database
			if hex.EncodeToString(sum[:]) != wantHex {
				mismatched = append(mismatched, "/"+rel)
			}
			if checked >= 32 {
				break
			}
		}
	}
	if checked > 0 {
		fact("fim.pkg_verified_count", strconv.Itoa(checked), "/var/lib/dpkg/info", domain.Observed)
		fact("fim.pkg_mismatch_count", strconv.Itoa(len(mismatched)), "/var/lib/dpkg/info", domain.Observed)
		if len(mismatched) > 0 {
			sort.Strings(mismatched)
			fact("fim.pkg_mismatches", strings.Join(mismatched, ","), "/var/lib/dpkg/info", domain.Observed)
		}
	} else {
		fact("fim.pkg_verified_count", "0", "/var/lib/dpkg/info", domain.NotObserved)
	}

	// 3. Optional user-supplied SHA-256 baseline file (--integrity-baseline)
	if strings.TrimSpace(c.BaselinePath) != "" {
		b.Coverage.Attempted++
		raw, err := os.ReadFile(c.BaselinePath) // #nosec G304 -- explicitly supplied by user via --integrity-baseline
		if err != nil {
			b.Coverage.Inconclusive++
			b.Diagnostics = append(b.Diagnostics, domain.Diagnostic{
				Code:        "BASELINE_READ_ERROR",
				Component:   "integrity",
				Operation:   "read_baseline",
				Target:      c.BaselinePath,
				Cause:       "could not read integrity baseline file",
				Impact:      "user-supplied file integrity baseline was not verified",
				Remediation: "verify the path and permissions of --integrity-baseline",
				Recoverable: true,
			})
			obs := domain.Fact(c.HostID, "fim.baseline_mismatch_count", "unknown", c.BaselinePath, "integrity", domain.Unknown, at)
			obs.ErrorCode = "ERROR"
			b.Observations = append(b.Observations, obs)
		} else {
			var bf BaselineFile
			if jerr := json.Unmarshal(raw, &bf); jerr != nil {
				b.Coverage.Inconclusive++
				obs := domain.Fact(c.HostID, "fim.baseline_mismatch_count", "unknown", c.BaselinePath, "integrity", domain.Unknown, at)
				obs.ErrorCode = "ERROR"
				b.Observations = append(b.Observations, obs)
			} else {
				b.Coverage.Successful++
				var baseMiss []string
				baseChecked := 0
				keys := make([]string, 0, len(bf.Files))
				for k := range bf.Files {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, absPath := range keys {
					if baseChecked >= 256 {
						break
					}
					rel := strings.TrimPrefix(filepath.Clean(absPath), "/")
					data, rerr := binRoot.Read(rel)
					if rerr != nil {
						baseMiss = append(baseMiss, absPath+"(unreadable)")
						continue
					}
					baseChecked++
					sum := sha256.Sum256(data)
					if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(bf.Files[absPath])) {
						baseMiss = append(baseMiss, absPath)
					}
				}
				fact("fim.baseline_checked_count", strconv.Itoa(baseChecked), c.BaselinePath, domain.Observed)
				fact("fim.baseline_mismatch_count", strconv.Itoa(len(baseMiss)), c.BaselinePath, domain.Observed)
				if len(baseMiss) > 0 {
					fact("fim.baseline_mismatches", strings.Join(baseMiss, ","), c.BaselinePath, domain.Observed)
				}
			}
		}
	}

	return b
}

func isCriticalBinRel(rel string) bool {
	return strings.HasPrefix(rel, "usr/bin/") ||
		strings.HasPrefix(rel, "usr/sbin/") ||
		strings.HasPrefix(rel, "bin/") ||
		strings.HasPrefix(rel, "sbin/")
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
