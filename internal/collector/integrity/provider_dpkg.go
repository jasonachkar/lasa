//go:build linux

package integrity

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"sort"
	"strings"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// criticalDpkgPackages covers authentication, privilege elevation, SSH, init,
// PAM, libc/loader, package management, firewall, audit, MAC, and scheduling.
var criticalDpkgPackages = []string{
	"apt",
	"apparmor",
	"auditd",
	"base-files",
	"coreutils",
	"cron",
	"dpkg",
	"gnupg",
	"iptables",
	"libc6",
	"libpam-modules",
	"libpam0g",
	"login",
	"nftables",
	"openssh-client",
	"openssh-server",
	"openssl",
	"passwd",
	"policykit-1",
	"polkitd",
	"sudo",
	"systemd",
	"util-linux",
}

func verifyDPKG(ctx context.Context, root linux.Reader, verifier FileVerifier, maxEntries int) VerifySummary {
	sum := VerifySummary{
		Provider:  "dpkg",
		Algorithm: "md5",
		TrustNote: "verified against local /var/lib/dpkg/info/*.md5sums (MD5 consistency check with local package database; not independent cryptographic provenance)",
	}
	budget := newBudget(maxEntries)
	seen := map[string]bool{}
	var exps []FileExpectation

	// Discover installed critical packages from /var/lib/dpkg/info/
	names, _, err := root.Names("var/lib/dpkg/info", 8192)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			sum.Error = "permission denied listing /var/lib/dpkg/info"
			return sum
		}
		// Fallback to direct probing of known critical package names (supports minimal unit-test fixtures)
		for _, pkg := range criticalDpkgPackages {
			names = append(names, pkg+".md5sums", pkg+":amd64.md5sums", pkg+":arm64.md5sums")
		}
	}
	sort.Strings(names)

	critSet := make(map[string]bool, len(criticalDpkgPackages))
	for _, p := range criticalDpkgPackages {
		critSet[p] = true
	}

	for _, name := range names {
		if ctx.Err() != nil {
			sum.Error = ctx.Err().Error()
			return sum
		}
		if !strings.HasSuffix(name, ".md5sums") {
			continue
		}
		pkgBase := strings.TrimSuffix(name, ".md5sums")
		if idx := strings.IndexByte(pkgBase, ':'); idx > 0 {
			pkgBase = pkgBase[:idx]
		}
		if !critSet[pkgBase] {
			continue
		}
		raw, rerr := root.Read("var/lib/dpkg/info/" + name)
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				sum.Unreadable = append(sum.Unreadable, "/var/lib/dpkg/info/"+name)
			}
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			sep := strings.IndexAny(line, " \t")
			if sep <= 0 {
				continue
			}
			wantHex := strings.ToLower(line[:sep])
			rawPath := strings.TrimSpace(line[sep+1:])
			if rawPath == "" {
				continue
			}
			rel := strings.TrimPrefix(rawPath, "/")
			if !isPrivilegedRelPath(rel) {
				continue
			}
			absPath := "/" + rel
			if seen[absPath] {
				continue
			}
			seen[absPath] = true
			if len(wantHex) != 32 {
				sum.InvalidEntries = append(sum.InvalidEntries, absPath)
				continue
			}
			if _, herr := hex.DecodeString(wantHex); herr != nil {
				sum.InvalidEntries = append(sum.InvalidEntries, absPath)
				continue
			}
			exps = append(exps, FileExpectation{
				Path:      absPath,
				Package:   pkgBase,
				Algorithm: "md5",
				DigestHex: wantHex,
			})
		}
	}

	// Enforce global entry budget explicitly and record skipped count so partial runs never PASS!
	for _, exp := range exps {
		out := verifier.Verify(ctx, exp, budget)
		applyOutcome(&sum, out)
		if out.Status == "cancelled" {
			break
		}
	}
	finalizeSummary(&sum)
	return sum
}
