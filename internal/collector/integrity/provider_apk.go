//go:build linux

package integrity

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"strconv"
	"strings"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

var criticalAPKPackages = map[string]bool{
	"alpine-baselayout": true,
	"apk-tools":         true,
	"audit":             true,
	"busybox":           true,
	"doas":              true,
	"iptables":          true,
	"libcrypto3":        true,
	"libssl3":           true,
	"linux-pam":         true,
	"musl":              true,
	"nftables":          true,
	"openrc":            true,
	"openssh-client":    true,
	"openssh-server":    true,
	"openssl":           true,
	"shadow":            true,
	"sudo":              true,
}

// verifyAPK parses Alpine's native /lib/apk/db/installed database directly
// without executing apk or package scripts. APK stores file digests in Z: lines
// as Q1<base64(sha1)> (APK v2) or Q2<base64(sha256)> (APK v3).
func verifyAPK(ctx context.Context, pkgRoot linux.Reader, verifier FileVerifier, maxEntries int) VerifySummary {
	sum := VerifySummary{
		Provider:  "apk",
		Algorithm: "sha1/sha256",
		TrustNote: "verified against local /lib/apk/db/installed (APK Q1 SHA-1 / Q2 SHA-256 records; consistency check with local package database)",
	}
	raw, err := pkgRoot.Read("lib/apk/db/installed")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			sum.Error = "permission denied reading /lib/apk/db/installed"
		} else {
			sum.Error = err.Error()
		}
		return sum
	}

	budget := newBudget(maxEntries)
	exps, invalid := parseAPKIntegrityEntries(string(raw))
	sum.InvalidEntries = append(sum.InvalidEntries, invalid...)

	algSeen := map[string]bool{}
	for _, exp := range exps {
		algSeen[exp.Algorithm] = true
		out := verifier.Verify(ctx, exp, budget)
		applyOutcome(&sum, out)
		if out.Status == "cancelled" {
			break
		}
	}
	if algSeen["sha256"] && !algSeen["sha1"] {
		sum.Algorithm = "sha256"
	} else if algSeen["sha1"] && !algSeen["sha256"] {
		sum.Algorithm = "sha1"
	}
	finalizeSummary(&sum)
	return sum
}

func parseAPKIntegrityEntries(raw string) ([]FileExpectation, []string) {
	var out []FileExpectation
	var invalid []string
	seen := map[string]bool{}

	var curPkg, curDir, curFile string
	var curMode os.FileMode
	var curUID uint32
	var hasMode, hasUID bool

	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			curPkg, curDir, curFile = "", "", ""
			hasMode, hasUID = false, false
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := strings.TrimSpace(line[2:])
		switch line[0] {
		case 'P':
			curPkg = val
			curDir, curFile = "", ""
		case 'F':
			curDir = strings.TrimPrefix(val, "/")
			curFile = ""
			hasMode, hasUID = false, false
		case 'R':
			curFile = val
			hasMode, hasUID = false, false
		case 'a':
			// File permissions in APK installed DB: uid:gid:mode (octal)
			parts := strings.Split(val, ":")
			if len(parts) >= 3 {
				if uid, err := strconv.ParseUint(parts[0], 10, 32); err == nil {
					curUID = uint32(uid)
					hasUID = true
				}
				if mode, err := strconv.ParseUint(parts[2], 8, 32); err == nil {
					curMode = os.FileMode(mode) & os.ModePerm
					hasMode = true
				}
			}
		case 'Z':
			if !criticalAPKPackages[curPkg] || curFile == "" {
				continue
			}
			rel := path.Join(curDir, curFile)
			if !isPrivilegedRelPath(rel) {
				continue
			}
			absPath := "/" + rel
			if seen[absPath] {
				continue
			}
			seen[absPath] = true
			alg, hexDigest, ok := decodeAPKDigest(val)
			if !ok {
				invalid = append(invalid, absPath)
				continue
			}
			out = append(out, FileExpectation{
				Path:      absPath,
				Package:   curPkg,
				Algorithm: alg,
				DigestHex: hexDigest,
				CheckMode: hasMode,
				ModePerm:  curMode,
				CheckUID:  hasUID,
				UID:       curUID,
			})
		}
	}
	if err := sc.Err(); err != nil {
		invalid = append(invalid, "/lib/apk/db/installed:"+err.Error())
	}
	return out, invalid
}

func decodeAPKDigest(z string) (alg, hexDigest string, ok bool) {
	switch {
	case strings.HasPrefix(z, "Q1"):
		b, err := base64.StdEncoding.DecodeString(z[2:])
		if err != nil || len(b) != 20 {
			return "", "", false
		}
		return "sha1", hex.EncodeToString(b), true
	case strings.HasPrefix(z, "Q2"):
		b, err := base64.StdEncoding.DecodeString(z[2:])
		if err != nil || len(b) != 32 {
			return "", "", false
		}
		return "sha256", hex.EncodeToString(b), true
	default:
		return "", "", false
	}
}
