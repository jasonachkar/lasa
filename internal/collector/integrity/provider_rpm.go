//go:build linux

package integrity

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path"
	"strings"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"github.com/jasonachkar/lasa/internal/platform/rpmdb"
)

const (
	// RPM File flags
	rpmFileConfig = 1 << 0
	rpmFileGhost  = 1 << 6
	rpmFileMissOK = 1 << 3

	// RPM PGP hash algorithms
	rpmHashMD5    = 1
	rpmHashSHA1   = 2
	rpmHashSHA256 = 8
	rpmHashSHA512 = 10
)

var criticalRPMPackages = map[string]bool{
	"audit":           true,
	"coreutils":       true,
	"cron":            true,
	"cronie":          true,
	"crypto-policies": true,
	"dnf":             true,
	"dnf5":            true,
	"glibc":           true,
	"gnupg2":          true,
	"gpg2":            true,
	"iptables":        true,
	"iptables-nft":    true,
	"libopenssl1_1":   true,
	"libopenssl3":     true,
	"nftables":        true,
	"openssh":         true,
	"openssh-clients": true,
	"openssh-server":  true,
	"openssl-libs":    true,
	"pam":             true,
	"polkit":          true,
	"rpm":             true,
	"shadow":          true,
	"shadow-utils":    true,
	"sudo":            true,
	"systemd":         true,
	"util-linux":      true,
	"zypper":          true,
}

// verifyRPM inspects native RPM SQLite databases (/usr/lib/sysimage/rpm/rpmdb.sqlite
// or /var/lib/rpm/rpmdb.sqlite) using the strictly bounded, read-only pure-Go
// SQLite3 B-tree and RPM v3 header decoder with zero CGo and zero subprocesses.
// On unsupported RPM database backends (BerkeleyDB / NDB), it reports
// UnsupportedDB=true and Complete=false so LASA-INT-001 stays UNKNOWN (never PASS or N/A).
func verifyRPM(ctx context.Context, rootPath string, root linux.Reader, verifier FileVerifier, maxEntries int) VerifySummary {
	sum := VerifySummary{
		Provider:  "rpm-sqlite",
		Algorithm: "sha256",
		TrustNote: "verified against local rpmdb.sqlite RPM headers (SHA-256 records; consistency check with local package database)",
	}

	dbData, dbFmt, dbPath, readErr := rpmdb.ReadRPMDB(rootPath, root)
	if dbPath == "" {
		if readErr != nil {
			sum.Error = readErr.Error()
			return sum
		}
		backend, detail := detectNonSQLiteRPMBackend(rootPath, root)
		sum.Provider = backend
		sum.UnsupportedDB = true
		sum.Error = detail
		return sum
	}
	if dbFmt == "ndb" {
		sum.Provider = "rpm-ndb"
		sum.TrustNote = "verified against local RPM NDB Packages.db headers (SHA-256 records; consistency check with local package database)"
	}

	blobs, err := rpmdb.ExtractHeaderBlobs(ctx, dbFmt, dbData)
	if err != nil {
		sum.Error = fmt.Sprintf("parse %s: %v", dbPath, err)
		return sum
	}

	budget := newBudget(maxEntries)
	seen := map[string]bool{}
	var exps []FileExpectation

	for _, blob := range blobs {
		if ctx.Err() != nil {
			sum.Error = ctx.Err().Error()
			return sum
		}
		parsed, inv := parseRPMHeaderEntries(blob, seen)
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

// parseRPMHeaderEntries parses an RPM database header blob (either raw header
// without magic [as stored inside rpmdb.sqlite Packages.blob] or with 8-byte
// RPM header magic 8e ad e8 01 00 00 00 00) and extracts FileExpectation items
// for critical packages.
func parseRPMHeaderEntries(blob []byte, seen map[string]bool) ([]FileExpectation, []string) {
	off := 0
	if len(blob) >= 16 && blob[0] == 0x8e && blob[1] == 0xad && blob[2] == 0xe8 && blob[3] == 0x01 {
		off = 8
	}
	if off+8 > len(blob) {
		return nil, nil
	}
	nindexU := uint64(binary.BigEndian.Uint32(blob[off : off+4]))
	hsizeU := uint64(binary.BigEndian.Uint32(blob[off+4 : off+8]))
	blobLen := uint64(len(blob))
	if nindexU == 0 || nindexU > 2048 || hsizeU == 0 || hsizeU > math.MaxInt || uint64(off)+8+nindexU*16+hsizeU > blobLen {
		return nil, nil
	}
	nindex := int(nindexU)
	hsize := int(hsizeU)
	indexStart := off + 8
	store := blob[indexStart+nindex*16 : indexStart+nindex*16+hsize]

	var pkgName string
	var dirNames, baseNames, fileDigests []string
	var dirIndexes, fileFlags []uint32
	var fileModes []uint16
	digestAlgo := uint32(rpmHashMD5) // RPM default when RPMTAG_FILEDIGESTALGO is omitted

	for i := 0; i < nindex; i++ {
		eOff := indexStart + i*16
		tag := binary.BigEndian.Uint32(blob[eOff : eOff+4])
		typ := binary.BigEndian.Uint32(blob[eOff+4 : eOff+8])
		dataOffU := uint64(binary.BigEndian.Uint32(blob[eOff+8 : eOff+12]))
		countU := uint64(binary.BigEndian.Uint32(blob[eOff+12 : eOff+16]))
		if dataOffU >= uint64(len(store)) || dataOffU > math.MaxInt || countU > 65536 {
			continue
		}
		dataOff := int(dataOffU)
		count := int(countU)
		switch tag {
		case rpmdb.TagName:
			if typ == rpmdb.TypeString {
				pkgName = rpmdb.ReadCStrAt(store, dataOff)
			}
		case rpmdb.TagFileDigestAlgo:
			if typ == rpmdb.TypeInt32 && dataOff+4 <= len(store) {
				digestAlgo = binary.BigEndian.Uint32(store[dataOff : dataOff+4])
			}
		case rpmdb.TagDirNames:
			if typ == rpmdb.TypeStringArray {
				dirNames = rpmdb.ReadCStrArray(store, dataOff, count)
			}
		case rpmdb.TagBaseNames:
			if typ == rpmdb.TypeStringArray {
				baseNames = rpmdb.ReadCStrArray(store, dataOff, count)
			}
		case rpmdb.TagFileDigests:
			if typ == rpmdb.TypeStringArray {
				fileDigests = rpmdb.ReadCStrArray(store, dataOff, count)
			}
		case rpmdb.TagDirIndexes:
			if typ == rpmdb.TypeInt32 && dataOff+count*4 <= len(store) {
				dirIndexes = make([]uint32, count)
				for j := 0; j < count; j++ {
					dirIndexes[j] = binary.BigEndian.Uint32(store[dataOff+j*4 : dataOff+j*4+4])
				}
			}
		case rpmdb.TagFileFlags:
			if typ == rpmdb.TypeInt32 && dataOff+count*4 <= len(store) {
				fileFlags = make([]uint32, count)
				for j := 0; j < count; j++ {
					fileFlags[j] = binary.BigEndian.Uint32(store[dataOff+j*4 : dataOff+j*4+4])
				}
			}
		case rpmdb.TagFileModes:
			if typ == rpmdb.TypeInt16 && dataOff+count*2 <= len(store) {
				fileModes = make([]uint16, count)
				for j := 0; j < count; j++ {
					fileModes[j] = binary.BigEndian.Uint16(store[dataOff+j*2 : dataOff+j*2+2])
				}
			}
		}
	}

	if !criticalRPMPackages[pkgName] {
		return nil, nil
	}

	alg := ""
	switch digestAlgo {
	case rpmHashSHA256:
		alg = "sha256"
	case rpmHashSHA512:
		alg = "sha512"
	case rpmHashSHA1:
		alg = "sha1"
	case rpmHashMD5:
		alg = "md5"
	default:
		alg = fmt.Sprintf("rpm-algo-%d", digestAlgo)
	}
	wantLen := expectedHexLen(alg)

	var out []FileExpectation
	var invalid []string
	nFiles := len(baseNames)
	for i := 0; i < nFiles && i < len(dirIndexes) && i < len(fileDigests); i++ {
		if i < len(fileFlags) && fileFlags[i]&(rpmFileConfig|rpmFileGhost|rpmFileMissOK) != 0 {
			continue // skip configuration/ghost/missingok files
		}
		if i < len(fileModes) && (fileModes[i]&0o170000) != 0o100000 {
			continue // regular files only
		}
		dIdx := int(dirIndexes[i])
		if dIdx < 0 || dIdx >= len(dirNames) {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fileDigests[i]))
		if digest == "" {
			continue
		}
		absPath := path.Clean(dirNames[dIdx] + baseNames[i])
		if !isPrivilegedRelPath(absPath) || seen[absPath] {
			continue
		}
		seen[absPath] = true
		if wantLen > 0 {
			if len(digest) != wantLen {
				invalid = append(invalid, absPath)
				continue
			}
			if _, err := hex.DecodeString(digest); err != nil {
				invalid = append(invalid, absPath)
				continue
			}
		}
		exp := FileExpectation{
			Path:      absPath,
			Package:   pkgName,
			Algorithm: alg,
			DigestHex: digest,
		}
		if i < len(fileModes) {
			exp.CheckMode = true
			exp.ModePerm = os.FileMode(fileModes[i]) & os.ModePerm
		}
		out = append(out, exp)
	}
	return out, invalid
}

func detectNonSQLiteRPMBackend(rootPath string, root linux.Reader) (string, string) {
	exists := func(rel string) bool {
		if rootPath != "" {
			f, err := linux.OpenRegular(rootPath, rel)
			if err == nil {
				_ = f.Close()
				return true
			}
			return false
		}
		if root != nil {
			_, err := root.Read(rel)
			return err == nil
		}
		return false
	}
	for _, p := range []string{"var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages"} {
		if exists(p) {
			return "rpm-bdb-unsupported", fmt.Sprintf("RPM database uses legacy BerkeleyDB backend (/%s); LASA pure-Go reader supports rpmdb.sqlite and RPM NDB (Packages.db)", p)
		}
	}
	return "rpm-unsupported-db", "no readable rpmdb.sqlite or RPM NDB Packages.db database found (unsupported BerkeleyDB backend or absent RPM database)"
}
