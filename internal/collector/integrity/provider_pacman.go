//go:build linux

package integrity

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const maxMtreeDecompressed = 4 << 20

var criticalPacmanPackages = map[string]bool{
	"audit":        true,
	"coreutils":    true,
	"cronie":       true,
	"glibc":        true,
	"gnupg":        true,
	"iptables":     true,
	"iptables-nft": true,
	"nftables":     true,
	"openssh":      true,
	"openssl":      true,
	"pacman":       true,
	"pam":          true,
	"polkit":       true,
	"shadow":       true,
	"sudo":         true,
	"systemd":      true,
	"util-linux":   true,
}

// verifyPacman reads gzip-compressed BSD mtree records directly from
// /var/lib/pacman/local/<pkg>-<ver>/mtree and verifies SHA-256 file digests
// and permissions on critical Arch Linux packages without invoking pacman.
func verifyPacman(ctx context.Context, root linux.Reader, verifier FileVerifier, maxEntries int) VerifySummary {
	sum := VerifySummary{
		Provider:  "pacman",
		Algorithm: "sha256",
		TrustNote: "verified against local /var/lib/pacman/local/*/mtree (SHA-256 records; consistency check with local package database)",
	}
	dirs, _, err := root.Names("var/lib/pacman/local", 8192)
	if err != nil {
		sum.Error = err.Error()
		return sum
	}
	sort.Strings(dirs)

	budget := newBudget(maxEntries)
	seen := map[string]bool{}
	var exps []FileExpectation

	for _, dir := range dirs {
		if ctx.Err() != nil {
			sum.Error = ctx.Err().Error()
			return sum
		}
		pkgName := pacmanDirToPkgName(dir)
		if !criticalPacmanPackages[pkgName] {
			continue
		}
		raw, rerr := root.Read("var/lib/pacman/local/" + dir + "/mtree")
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				sum.Unreadable = append(sum.Unreadable, "/var/lib/pacman/local/"+dir+"/mtree")
			}
			continue
		}
		mtreeText, derr := gunzipBounded(raw, maxMtreeDecompressed)
		if derr != nil {
			sum.InvalidEntries = append(sum.InvalidEntries, "/var/lib/pacman/local/"+dir+"/mtree")
			continue
		}
		parsed, inv := parsePacmanMtree(pkgName, mtreeText, seen)
		exps = append(exps, parsed...)
		sum.InvalidEntries = append(sum.InvalidEntries, inv...)
	}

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

func pacmanDirToPkgName(dir string) string {
	// Format: <name>-<pkgver>-<pkgrel>
	i := strings.LastIndexByte(dir, '-')
	if i <= 0 {
		return dir
	}
	j := strings.LastIndexByte(dir[:i], '-')
	if j <= 0 {
		return dir[:i]
	}
	return dir[:j]
}

func gunzipBounded(raw []byte, limit int64) (string, error) {
	// Accept either gzip-compressed mtree (standard Arch) or plain mtree text (fixtures)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		defer gz.Close()
		out, err := io.ReadAll(io.LimitReader(gz, limit+1))
		if err != nil {
			return "", err
		}
		if int64(len(out)) > limit {
			return "", errors.New("mtree exceeds decompressed byte limit")
		}
		return string(out), nil
	}
	if int64(len(raw)) > limit {
		return "", errors.New("mtree exceeds byte limit")
	}
	return string(raw), nil
}

func parsePacmanMtree(pkg, text string, seen map[string]bool) ([]FileExpectation, []string) {
	var out []FileExpectation
	var invalid []string
	defType := "file"
	var defMode os.FileMode
	hasDefMode := false

	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "/set" {
			for _, kv := range fields[1:] {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				switch k {
				case "type":
					defType = v
				case "mode":
					if m, err := strconv.ParseUint(v, 8, 32); err == nil {
						defMode = os.FileMode(m) & os.ModePerm
						hasDefMode = true
					}
				}
			}
			continue
		}
		if strings.HasPrefix(fields[0], "/") {
			continue
		}
		rel := strings.TrimPrefix(unescapeMtreePath(fields[0]), "./")
		if strings.HasPrefix(rel, ".") || !isPrivilegedRelPath(rel) {
			continue
		}
		entryType := defType
		mode := defMode
		hasMode := hasDefMode
		sha256Hex := ""
		linkTarget := ""
		for _, kv := range fields[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			switch k {
			case "type":
				entryType = v
			case "mode":
				if m, err := strconv.ParseUint(v, 8, 32); err == nil {
					mode = os.FileMode(m) & os.ModePerm
					hasMode = true
				}
			case "sha256digest":
				sha256Hex = strings.ToLower(v)
			case "link":
				linkTarget = unescapeMtreePath(v)
			}
		}
		absPath := "/" + rel
		if seen[absPath] {
			continue
		}
		if entryType == "link" && linkTarget != "" {
			seen[absPath] = true
			out = append(out, FileExpectation{
				Path:       absPath,
				Package:    pkg,
				Algorithm:  "sha256",
				IsSymlink:  true,
				LinkTarget: linkTarget,
			})
			continue
		}
		if entryType != "file" || sha256Hex == "" {
			continue
		}
		seen[absPath] = true
		if len(sha256Hex) != 64 {
			invalid = append(invalid, absPath)
			continue
		}
		if _, err := hex.DecodeString(sha256Hex); err != nil {
			invalid = append(invalid, absPath)
			continue
		}
		out = append(out, FileExpectation{
			Path:      absPath,
			Package:   pkg,
			Algorithm: "sha256",
			DigestHex: sha256Hex,
			CheckMode: hasMode,
			ModePerm:  mode,
		})
	}
	if err := sc.Err(); err != nil {
		invalid = append(invalid, pkg+":mtree:"+err.Error())
	}
	return out, invalid
}

func unescapeMtreePath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			switch s[i+1 : i+4] {
			case "040":
				b.WriteByte(' ')
				i += 3
				continue
			case "011":
				b.WriteByte('\t')
				i += 3
				continue
			case "012":
				b.WriteByte('\n')
				i += 3
				continue
			case "043":
				b.WriteByte('#')
				i += 3
				continue
			case "134":
				b.WriteByte('\\')
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
