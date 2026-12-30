package darwin

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- Apple CodeDirectory hashType=1 legacy SHA-1 verification only
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"debug/macho"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Additional Apple Code Signing slot and hash-type constants (<Security/CSCommon.h>).
const (
	CSSlotCodeDirectory uint32 = 0
	CSSlotInfoSlot      uint32 = 1 // special slot -1
	CSSlotResourceDir   uint32 = 3 // special slot -3 (CodeResources)
	CSSlotEntitlements  uint32 = 5 // special slot -5
	CSSlotCMSSignature  uint32 = 0x10000
	CSSlotStapledTicket uint32 = 0x10001

	CSHashTypeSHA1        uint8 = 1
	CSHashTypeSHA256      uint8 = 2
	CSHashTypeSHA256Trunc uint8 = 3
	CSHashTypeSHA384      uint8 = 4

	maxNestedBundleItems = 32
)

var (
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA1            = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidAppleCDHashAttr = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 9, 1}
	oidRSAEncryption   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA1WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSAWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
)

// SliceVerification records verification outcome for one Mach-O architecture slice.
type SliceVerification struct {
	Arch                 string `json:"arch"`
	SignaturePresent     bool   `json:"signature_present"`
	CodeHashesValid      bool   `json:"code_hashes_valid"`
	CodeHashesChecked    int    `json:"code_hashes_checked"`
	CMSSigned            bool   `json:"cms_signed"`
	CMSSignatureVerified bool   `json:"cms_signature_verified"`
	TrustChainValidated  bool   `json:"trust_chain_validated"`
	Detail               string `json:"detail,omitempty"`
}

// NestedVerification records bounded verification of nested app bundle items.
type NestedVerification struct {
	Total     int  `json:"total"`
	Verified  int  `json:"verified"`
	Failed    int  `json:"failed"`
	Skipped   int  `json:"skipped"`
	Truncated bool `json:"truncated,omitempty"`
}

// SignatureVerification separates signature presence, cryptographic CodeDirectory
// page-hash integrity, multi-architecture slice integrity, CMS cryptographic
// signature verification, X.509 trust-chain validation, bundle CodeResources seal
// integrity, nested bundle verification, and local stapled ticket metadata.
// Online revocation and online notarization checks are NEVER performed during
// offline scanning.
type SignatureVerification struct {
	Path                         string              `json:"path"`
	SignaturePresent             bool                `json:"signature_present"`
	CodeHashesValid              bool                `json:"code_hashes_valid"`
	CodeHashesChecked            int                 `json:"code_hashes_checked"`
	SlicesChecked                int                 `json:"slices_checked"`
	AllSlicesValid               bool                `json:"all_slices_valid"`
	SliceResults                 []SliceVerification `json:"slice_results,omitempty"`
	ResourceSealPresent          bool                `json:"resource_seal_present"`
	ResourceSealValid            bool                `json:"resource_seal_valid"`
	InfoPlistSealValid           bool                `json:"info_plist_seal_valid"`
	Nested                       *NestedVerification `json:"nested,omitempty"`
	AdHoc                        bool                `json:"ad_hoc"`
	LinkerSigned                 bool                `json:"linker_signed"`
	CMSSigned                    bool                `json:"cms_signed"`
	CMSSignatureVerified         bool                `json:"cms_signature_verified"`
	TrustChainValidated          bool                `json:"trust_chain_validated"`
	CryptographicallyValid       bool                `json:"cryptographically_valid"`
	CurrentlyTrusted             bool                `json:"currently_trusted"`
	CodeSigningUsageValid        bool                `json:"code_signing_usage_valid"`
	SigningID                    string              `json:"signing_id,omitempty"`
	TeamID                       string              `json:"team_id,omitempty"`
	HashAlgorithm                string              `json:"hash_algorithm,omitempty"`
	SignerSubjects               []string            `json:"signer_subjects,omitempty"`
	AppleIssuedChain             bool                `json:"apple_issued_chain,omitempty"`
	StapledTicketPresent         bool                `json:"stapled_ticket_present"`
	StapledTicketVerifiedOffline bool                `json:"stapled_ticket_verified_offline"` // Always false without Apple ticket verifier
	OnlineRevocationChecked      bool                `json:"online_revocation_checked"`       // Always false in offline mode
	OnlineNotarizationChecked    bool                `json:"online_notarization_checked"`     // Always false in offline mode
	NotarizationVerified         bool                `json:"notarization_verified"`           // Always false without current notarization evidence
	RevocationVerified           bool                `json:"revocation_verified"`             // Always false without current revocation evidence
	NativeTrustChecked           bool                `json:"native_trust_checked"`            // CGO-free builds cannot call Security.framework
	Detail                       string              `json:"detail,omitempty"`
}

// VerifyMachOSignature verifies embedded LC_CODE_SIGNATURE CodeDirectory page
// hashes across ALL architecture slices, cryptographically verifies the PKCS#7/CMS
// signature over the CodeDirectory when present, and optionally verifies bundle
// seal files (Info.plist, Contents/_CodeSignature/CodeResources) and bounded
// nested bundle items strictly read-only and offline in pure Go.
func VerifyMachOSignature(binaryPath, bundleRoot string) (SignatureVerification, error) {
	v := SignatureVerification{Path: binaryPath}
	f, err := os.Open(binaryPath) // #nosec G304 -- read-only signature inspection of target binary
	if err != nil {
		return v, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return v, err
	}
	if !st.Mode().IsRegular() {
		return v, errors.New("nested target is not a regular file")
	}
	if st.Size() < 28 || st.Size() > MaxMachOSize {
		return v, fmt.Errorf("file size %d outside Mach-O bounds", st.Size())
	}

	slices, err := openAllMachOSlices(f, st.Size())
	if err != nil {
		return v, err
	}
	if len(slices) == 0 {
		return v, errors.New("Mach-O contains no readable slices")
	}

	allValid := true
	primarySet := false
	for _, sl := range slices {
		sr := io.NewSectionReader(f, sl.offset, sl.size)
		sv := SliceVerification{Arch: sl.arch}
		blob, found := extractCodeSigBlob(sl.file, sr, sl.size)
		if !found {
			sv.Detail = "no embedded LC_CODE_SIGNATURE load command"
			allValid = false
			v.SliceResults = append(v.SliceResults, sv)
			v.SlicesChecked++
			continue
		}
		tmp := SignatureVerification{Path: binaryPath}
		// Only check bundle seal files once against the primary slice.
		bRoot := ""
		if !primarySet {
			bRoot = bundleRoot
		}
		tmp, err = verifySuperBlob(tmp, sr, blob, bRoot)
		if err != nil {
			sv.Detail = err.Error()
			allValid = false
			v.SliceResults = append(v.SliceResults, sv)
			v.SlicesChecked++
			continue
		}
		sv.SignaturePresent = tmp.SignaturePresent
		sv.CodeHashesValid = tmp.CodeHashesValid
		sv.CodeHashesChecked = tmp.CodeHashesChecked
		sv.CMSSigned = tmp.CMSSigned
		sv.CMSSignatureVerified = tmp.CMSSignatureVerified
		sv.TrustChainValidated = tmp.TrustChainValidated
		sv.Detail = tmp.Detail
		if !sv.SignaturePresent || !sv.CodeHashesValid {
			allValid = false
		}
		if !primarySet {
			primarySet = true
			v.SignaturePresent = tmp.SignaturePresent
			v.CodeHashesValid = tmp.CodeHashesValid
			v.CodeHashesChecked = tmp.CodeHashesChecked
			v.ResourceSealPresent = tmp.ResourceSealPresent
			v.ResourceSealValid = tmp.ResourceSealValid
			v.InfoPlistSealValid = tmp.InfoPlistSealValid
			v.AdHoc = tmp.AdHoc
			v.LinkerSigned = tmp.LinkerSigned
			v.CMSSigned = tmp.CMSSigned
			v.CMSSignatureVerified = tmp.CMSSignatureVerified
			v.TrustChainValidated = tmp.TrustChainValidated
			v.CodeSigningUsageValid = tmp.CodeSigningUsageValid
			v.SigningID = tmp.SigningID
			v.TeamID = tmp.TeamID
			v.HashAlgorithm = tmp.HashAlgorithm
			v.SignerSubjects = tmp.SignerSubjects
			v.AppleIssuedChain = tmp.AppleIssuedChain
			v.StapledTicketPresent = tmp.StapledTicketPresent
			v.Detail = tmp.Detail
		} else {
			// Conjunctive slice guarantees: any bad slice invalidates aggregate validity.
			v.CodeHashesValid = v.CodeHashesValid && tmp.CodeHashesValid
			v.CodeHashesChecked += tmp.CodeHashesChecked
			if tmp.CMSSigned && !tmp.CMSSignatureVerified {
				v.CMSSignatureVerified = false
			}
			if v.TrustChainValidated && !tmp.TrustChainValidated {
				v.TrustChainValidated = false
			}
			if v.CodeSigningUsageValid && !tmp.CodeSigningUsageValid {
				v.CodeSigningUsageValid = false
			}
			if v.AppleIssuedChain && !tmp.AppleIssuedChain {
				v.AppleIssuedChain = false
			}
		}
		v.SliceResults = append(v.SliceResults, sv)
		v.SlicesChecked++
	}
	v.AllSlicesValid = v.SlicesChecked > 0 && allValid
	v.CryptographicallyValid = v.AllSlicesValid && v.CMSSignatureVerified && v.CodeHashesValid
	v.CurrentlyTrusted = v.CryptographicallyValid && v.TrustChainValidated && v.CodeSigningUsageValid

	if bundleRoot != "" {
		nested := verifyNestedBundleBinaries(bundleRoot)
		v.Nested = &nested
		// Never claim verified ticket/notarization from marker presence alone.
		if !v.StapledTicketPresent {
			if raw, rerr := os.ReadFile(filepath.Join(bundleRoot, "Contents", "CodeSignature")); rerr == nil && isLikelyTicketHeader(raw) { // #nosec G304 -- bundle ticket header check
				v.StapledTicketPresent = true
			}
		}
	}
	v.StapledTicketVerifiedOffline = false
	v.OnlineRevocationChecked = false
	v.OnlineNotarizationChecked = false
	v.NotarizationVerified = false
	v.RevocationVerified = false
	v.NativeTrustChecked = false
	return v, nil
}

type machoSlice struct {
	arch   string
	offset int64
	size   int64
	file   *macho.File
}

func openAllMachOSlices(r io.ReaderAt, size int64) ([]machoSlice, error) {
	var magicBuf [4]byte
	if _, err := r.ReadAt(magicBuf[:], 0); err != nil {
		return nil, err
	}
	magicBE := binary.BigEndian.Uint32(magicBuf[:])
	if magicBE == macho.MagicFat || magicBE == 0xcafebabf {
		ff, err := macho.NewFatFile(r)
		if err != nil {
			return nil, err
		}
		if len(ff.Arches) == 0 {
			return nil, errors.New("fat Mach-O contains no slices")
		}
		out := make([]machoSlice, 0, len(ff.Arches))
		for _, a := range ff.Arches {
			if int64(a.Offset)+int64(a.Size) > size {
				return nil, errors.New("fat slice out of bounds")
			}
			out = append(out, machoSlice{
				arch:   a.Cpu.String(),
				offset: int64(a.Offset),
				size:   int64(a.Size),
				file:   a.File,
			})
		}
		// Place arm64 first so primary metadata comes from native slice when present.
		for i := 1; i < len(out); i++ {
			if strings.Contains(strings.ToLower(out[i].arch), "arm64") {
				out[0], out[i] = out[i], out[0]
				break
			}
		}
		return out, nil
	}
	mf, err := macho.NewFile(r)
	if err != nil {
		return nil, err
	}
	return []machoSlice{{arch: mf.Cpu.String(), offset: 0, size: size, file: mf}}, nil
}

func isLikelyTicketHeader(raw []byte) bool {
	// Require Apple ticket magic ("s8ch") AND minimum header length so arbitrary
	// strings inside CodeResources plists never trigger false positives.
	return len(raw) >= 16 && bytes.HasPrefix(raw, []byte("s8ch"))
}

func extractCodeSigBlob(mf *macho.File, sr io.ReaderAt, sliceSize int64) ([]byte, bool) {
	for _, load := range mf.Loads {
		raw, ok := load.(macho.LoadBytes)
		if !ok || len(raw) < 16 {
			continue
		}
		if mf.ByteOrder.Uint32(raw[0:4]) != LoadCmdCodeSignature {
			continue
		}
		dataOff := int64(mf.ByteOrder.Uint32(raw[8:12]))
		dataSize := int64(mf.ByteOrder.Uint32(raw[12:16]))
		if dataSize <= 0 || dataSize > MaxCodeSigBytes || dataOff < 0 || dataOff+dataSize > sliceSize {
			return nil, false
		}
		blob := make([]byte, dataSize)
		if _, err := sr.ReadAt(blob, dataOff); err != nil {
			return nil, false
		}
		return blob, true
	}
	return nil, false
}

func verifySuperBlob(v SignatureVerification, sr io.ReaderAt, blob []byte, bundleRoot string) (SignatureVerification, error) {
	if len(blob) < 12 || binary.BigEndian.Uint32(blob[0:4]) != CSMagicEmbeddedSignature {
		return v, errors.New("invalid embedded signature SuperBlob")
	}
	totalLen := uint64(binary.BigEndian.Uint32(blob[4:8]))
	if totalLen < 12 || totalLen > uint64(len(blob)) {
		totalLen = uint64(len(blob))
	}
	count := binary.BigEndian.Uint32(blob[8:12])
	if count > MaxSuperBlobEntries {
		count = MaxSuperBlobEntries
	}
	if uint64(12)+uint64(count)*8 > totalLen {
		return v, errors.New("truncated SuperBlob index")
	}

	var primaryCD []byte
	var cmsBlob []byte
	for i := uint32(0); i < count; i++ {
		idxOff := 12 + i*8
		slotType := binary.BigEndian.Uint32(blob[idxOff : idxOff+4])
		subOff := binary.BigEndian.Uint32(blob[idxOff+4 : idxOff+8])
		if uint64(subOff)+8 > totalLen {
			continue
		}
		subMagic := binary.BigEndian.Uint32(blob[subOff : subOff+4])
		subLen := binary.BigEndian.Uint32(blob[subOff+4 : subOff+8])
		if subLen < 8 || uint64(subOff)+uint64(subLen) > totalLen {
			continue
		}
		sub := blob[subOff : subOff+subLen]

		switch slotType {
		case CSSlotCodeDirectory:
			if subMagic == CSMagicCodeDirectory && primaryCD == nil {
				primaryCD = sub
			}
		case CSSlotCMSSignature:
			if len(sub) > 8 {
				cmsBlob = sub[8:]
				v.CMSSigned = true
			}
		case CSSlotStapledTicket:
			if len(sub) > 8 && isLikelyTicketHeader(sub[8:]) {
				v.StapledTicketPresent = true
			}
		}
		// Alternate CodeDirectory (slot 0x1000..0x1005) — prefer SHA-256 over SHA-1.
		if subMagic == CSMagicCodeDirectory && slotType >= 0x1000 && slotType <= 0x1005 && len(sub) >= 40 {
			if sub[37] == CSHashTypeSHA256 {
				primaryCD = sub
			}
		}
	}

	if primaryCD == nil {
		v.Detail = "SuperBlob lacks CodeDirectory"
		return v, nil
	}

	v.SignaturePresent = true
	if cd, ok := parseCodeDirectory(primaryCD); ok {
		v.SigningID = cd.SigningID
		v.TeamID = cd.TeamID
		v.AdHoc = cd.AdHoc
		v.LinkerSigned = cd.LinkerSigned
	}

	if len(cmsBlob) > 0 {
		res := verifyCMSSignatureOffline(cmsBlob, primaryCD)
		v.SignerSubjects = res.subjects
		v.AppleIssuedChain = res.appleChain
		v.CMSSignatureVerified = res.sigVerified
		v.TrustChainValidated = res.chainVerified
		v.CodeSigningUsageValid = res.codeSigningUsage
		if !res.sigVerified && res.errDetail != "" {
			v.Detail = res.errDetail
		} else if res.sigVerified && !res.chainVerified && res.errDetail != "" && v.Detail == "" {
			v.Detail = res.errDetail
		}
	}

	if err := verifyCodeDirectoryHashes(&v, sr, primaryCD, bundleRoot); err != nil {
		v.Detail = err.Error()
		return v, nil
	}
	return v, nil
}

func verifyNestedBundleBinaries(bundleRoot string) NestedVerification {
	var nv NestedVerification
	subdirs := []string{
		filepath.Join(bundleRoot, "Contents", "Frameworks"),
		filepath.Join(bundleRoot, "Contents", "XPCServices"),
		filepath.Join(bundleRoot, "Contents", "Library", "LoginItems"),
	}
	seen := 0
	for _, dir := range subdirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(dir, name)
			var binPath, nestedRoot string
			switch {
			case strings.HasSuffix(name, ".framework"):
				base := strings.TrimSuffix(name, ".framework")
				binPath = filepath.Join(full, base)
				nestedRoot = full
			case strings.HasSuffix(name, ".xpc"):
				base := strings.TrimSuffix(name, ".xpc")
				binPath = filepath.Join(full, "Contents", "MacOS", base)
				nestedRoot = full
			case strings.HasSuffix(name, ".app"):
				base := strings.TrimSuffix(name, ".app")
				binPath = filepath.Join(full, "Contents", "MacOS", base)
				nestedRoot = full
			case strings.HasSuffix(name, ".dylib"):
				binPath = full
			default:
				continue
			}
			if _, serr := os.Lstat(binPath); serr != nil {
				continue
			}
			nv.Total++
			if seen >= maxNestedBundleItems {
				nv.Skipped++
				nv.Truncated = true
				continue
			}
			seen++
			resolved, ok := resolveBundleBinaryPath(bundleRoot, binPath)
			if !ok {
				nv.Failed++
				continue
			}
			// Verify nested CodeDirectory page hashes without recursive nested walk.
			res, err := verifySingleMachOLight(resolved, nestedRoot)
			if err != nil {
				nv.Skipped++
				continue
			}
			nv.Verified++
			if !res.SignaturePresent || !res.CodeHashesValid {
				nv.Failed++
			}
		}
	}
	return nv
}

const maxBundleSealFileBytes = 16 << 20

// resolveBundleBinaryPath resolves intra-bundle symlinks (such as standard
// .framework/Name -> Versions/Current/Name links) while rejecting any path
// that escapes bundleRoot or does not refer to a regular file.
func resolveBundleBinaryPath(bundleRoot, candidate string) (string, bool) {
	absRoot, err := filepath.Abs(bundleRoot)
	if err != nil {
		return "", false
	}
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = realRoot
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", false
	}
	realCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(absRoot, realCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	st, err := os.Lstat(realCand)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	return realCand, true
}

func readBundleFileBounded(bundleRoot, relPath string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("bundle seal file is not a regular file")
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("bundle seal file exceeds %d byte limit", limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("bundle seal file exceeds %d byte limit", limit)
	}
	return data, nil
}

func verifySingleMachOLight(binaryPath, bundleRoot string) (SignatureVerification, error) {
	v := SignatureVerification{Path: binaryPath}
	f, err := os.Open(binaryPath) // #nosec G304 -- bounded nested bundle Mach-O verification
	if err != nil {
		return v, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return v, err
	}
	if !st.Mode().IsRegular() {
		return v, errors.New("nested target is not a regular file")
	}
	if st.Size() < 28 || st.Size() > MaxMachOSize {
		return v, fmt.Errorf("nested file size %d outside Mach-O bounds", st.Size())
	}
	slices, err := openAllMachOSlices(f, st.Size())
	if err != nil {
		return v, err
	}
	if len(slices) == 0 {
		return v, errors.New("nested Mach-O contains no readable slices")
	}
	allValid := true
	primarySet := false
	for _, sl := range slices {
		sr := io.NewSectionReader(f, sl.offset, sl.size)
		blob, found := extractCodeSigBlob(sl.file, sr, sl.size)
		if !found {
			allValid = false
			continue
		}
		bRoot := ""
		if !primarySet {
			bRoot = bundleRoot
		}
		tmp, verr := verifySuperBlob(SignatureVerification{Path: binaryPath}, sr, blob, bRoot)
		if verr != nil || !tmp.SignaturePresent || !tmp.CodeHashesValid {
			allValid = false
		}
		if !primarySet && verr == nil {
			v = tmp
			primarySet = true
		} else if verr == nil {
			v.CodeHashesValid = v.CodeHashesValid && tmp.CodeHashesValid
			if tmp.CMSSigned && !tmp.CMSSignatureVerified {
				v.CMSSignatureVerified = false
			}
			if v.TrustChainValidated && !tmp.TrustChainValidated {
				v.TrustChainValidated = false
			}
		}
	}
	v.AllSlicesValid = allValid && primarySet
	v.CryptographicallyValid = v.AllSlicesValid && v.CMSSignatureVerified && v.CodeHashesValid
	v.CurrentlyTrusted = v.CryptographicallyValid && v.TrustChainValidated && v.CodeSigningUsageValid
	v.NotarizationVerified = false
	v.RevocationVerified = false
	v.NativeTrustChecked = false
	if !primarySet {
		return v, nil
	}
	return v, nil
}

func verifyCodeDirectoryHashes(v *SignatureVerification, sr io.ReaderAt, cd []byte, bundleRoot string) error {
	if len(cd) < 44 {
		return errors.New("CodeDirectory shorter than 44 bytes")
	}
	hashOff := binary.BigEndian.Uint32(cd[16:20])
	nSpecialSlots := binary.BigEndian.Uint32(cd[24:28])
	nCodeSlots := binary.BigEndian.Uint32(cd[28:32])
	codeLimit := int64(binary.BigEndian.Uint32(cd[32:36]))
	hashSize := int(cd[36])
	hashType := cd[37]
	pageSizeLog2 := cd[39]

	switch hashType {
	case CSHashTypeSHA1:
		v.HashAlgorithm = "sha1"
	case CSHashTypeSHA256, CSHashTypeSHA256Trunc:
		v.HashAlgorithm = "sha256"
	default:
		return fmt.Errorf("unsupported CodeDirectory hash type %d", hashType)
	}
	if hashSize == 0 || hashSize > 64 {
		return fmt.Errorf("invalid CodeDirectory hash size %d", hashSize)
	}
	pageSize := int64(1) << pageSizeLog2
	if pageSizeLog2 == 0 {
		pageSize = codeLimit
	}
	if pageSize <= 0 || pageSize > 16<<20 {
		return fmt.Errorf("invalid CodeDirectory page size %d", pageSize)
	}
	if nCodeSlots > 262144 {
		return fmt.Errorf("excessive CodeDirectory slot count %d", nCodeSlots)
	}
	endHashes := uint64(hashOff) + uint64(nCodeSlots)*uint64(hashSize)
	if endHashes > uint64(len(cd)) {
		return errors.New("CodeDirectory hashes extend beyond blob")
	}

	buf := make([]byte, pageSize)
	allValid := true
	checked := 0
	for i := uint32(0); i < nCodeSlots; i++ {
		off := int64(i) * pageSize
		readLen := pageSize
		if off+readLen > codeLimit {
			readLen = codeLimit - off
		}
		if readLen <= 0 {
			break
		}
		n, err := sr.ReadAt(buf[:readLen], off)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read code page %d: %w", i, err)
		}
		computed := digestBytes(hashType, hashSize, buf[:n])
		slotStart := int(hashOff) + int(i)*hashSize
		expected := cd[slotStart : slotStart+hashSize]
		checked++
		if !bytes.Equal(computed, expected) {
			allValid = false
			v.Detail = fmt.Sprintf("code page %d hash mismatch", i)
			break
		}
	}
	v.CodeHashesChecked = checked
	v.CodeHashesValid = allValid && checked > 0

	// Special slots are stored immediately before hashOff in reverse order (-1, -2, -3, ...).
	if bundleRoot != "" && nSpecialSlots >= 1 && hashOff >= uint32(hashSize) {
		if nSpecialSlots >= CSSlotInfoSlot && uint64(hashOff) >= uint64(CSSlotInfoSlot)*uint64(hashSize) {
			slotOff := int(hashOff) - int(CSSlotInfoSlot)*hashSize
			exp := cd[slotOff : slotOff+hashSize]
			if !isAllZero(exp) {
				if raw, err := readBundleFileBounded(bundleRoot, filepath.Join("Contents", "Info.plist"), maxBundleSealFileBytes); err == nil {
					v.InfoPlistSealValid = bytes.Equal(digestBytes(hashType, hashSize, raw), exp)
				}
			}
		}
		if nSpecialSlots >= CSSlotResourceDir && uint64(hashOff) >= uint64(CSSlotResourceDir)*uint64(hashSize) {
			slotOff := int(hashOff) - int(CSSlotResourceDir)*hashSize
			exp := cd[slotOff : slotOff+hashSize]
			if !isAllZero(exp) {
				v.ResourceSealPresent = true
				if raw, err := readBundleFileBounded(bundleRoot, filepath.Join("Contents", "_CodeSignature", "CodeResources"), maxBundleSealFileBytes); err == nil {
					v.ResourceSealValid = bytes.Equal(digestBytes(hashType, hashSize, raw), exp)
				}
			}
		}
	}
	return nil
}

func digestBytes(hashType uint8, hashSize int, data []byte) []byte {
	var sum []byte
	switch hashType {
	case CSHashTypeSHA1:
		h := sha1.Sum(data) // #nosec G401 -- verifying Apple legacy CodeDirectory SHA-1 slot
		sum = h[:]
	default:
		h := sha256.Sum256(data)
		sum = h[:]
	}
	if len(sum) > hashSize {
		return sum[:hashSize]
	}
	return sum
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

type cmsVerifyResult struct {
	subjects         []string
	appleChain       bool
	sigVerified      bool
	chainVerified    bool
	codeSigningUsage bool
	errDetail        string
}

type cmsVerifyOptions struct {
	Roots *x509.CertPool
	Now   time.Time
}

// Apple Root CA SHA-256 fingerprints. Publisher identity requires a verified
// chain that terminates at one of these roots; certificate common names are
// never sufficient.
var appleRootSHA256 = map[string]struct{}{
	"b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024": {}, // Apple Root CA
	"c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050": {}, // Apple Root CA - G2
	"63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179": {}, // Apple Root CA - G3
}

var oidSubjectKeyID = asn1.ObjectIdentifier{2, 5, 29, 14}

type asn1AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type asn1Attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type asn1IssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber asn1.RawValue
}

type asn1SignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    asn1AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm asn1AlgorithmIdentifier
	Signature          []byte
}

// verifyCMSSignatureOffline parses PKCS#7/CMS SignedData, verifies the signer's
// cryptographic signature over signedAttrs (or the CodeDirectory blob) and checks
// messageDigest against primaryCD, and attempts offline X.509 chain validation
// against the system trust store without any CRL/OCSP network requests.
func verifyCMSSignatureOffline(cms, primaryCD []byte) cmsVerifyResult {
	return verifyCMSSignature(cms, primaryCD, cmsVerifyOptions{})
}

func verifyCMSSignature(cms, primaryCD []byte, opt cmsVerifyOptions) cmsVerifyResult {
	var res cmsVerifyResult
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(cms, &ci); err != nil || len(ci.Content.Bytes) == 0 {
		res.errDetail = "invalid CMS ContentInfo"
		return res
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		CRLs             asn1.RawValue `asn1:"optional,tag:1"`
		SignerInfos      asn1.RawValue `asn1:"set"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(sd.Certificates.Bytes) == 0 {
		res.errDetail = "invalid CMS SignedData"
		return res
	}
	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil || len(certs) == 0 {
		res.errDetail = "failed to parse CMS X.509 certificates"
		return res
	}
	for _, c := range certs {
		if c.Subject.CommonName != "" {
			res.subjects = append(res.subjects, c.Subject.CommonName)
		}
	}

	if len(sd.SignerInfos.Bytes) == 0 {
		res.errDetail = "CMS SignedData contains no SignerInfo"
		return res
	}
	var si asn1SignerInfo
	if _, err := asn1.Unmarshal(sd.SignerInfos.Bytes, &si); err != nil {
		res.errDetail = "failed to parse CMS SignerInfo"
		return res
	}

	leaf := matchCMSSignerCertificate(certs, si.SID)
	if leaf == nil {
		res.errDetail = "CMS signer certificate not found"
		return res
	}
	res.codeSigningUsage = certificateHasCodeSigningUsage(leaf)
	if !res.codeSigningUsage {
		res.errDetail = "signer certificate lacks code-signing usage"
		return res
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		res.errDetail = "signer certificate is outside its current validity window"
		// Continue cryptographic verification, but never treat the chain as currently trusted.
	}

	hashAlgo, ok := cmsDigestCryptoHash(si.DigestAlgorithm.Algorithm)
	if !ok {
		res.errDetail = "unsupported CMS digest algorithm"
		return res
	}
	if sigHash, hasSigHash := cmsDigestCryptoHash(si.SignatureAlgorithm.Algorithm); hasSigHash && !si.SignatureAlgorithm.Algorithm.Equal(oidRSAEncryption) && sigHash != hashAlgo {
		res.errDetail = "CMS signature algorithm digest mismatches DigestAlgorithm"
		return res
	}

	signedData := primaryCD
	if len(si.SignedAttrs.FullBytes) > 0 {
		digestMatch := false
		var attrs []asn1Attribute
		rest := si.SignedAttrs.Bytes
		for len(rest) > 0 {
			var attr asn1Attribute
			next, aerr := asn1.Unmarshal(rest, &attr)
			if aerr != nil {
				res.errDetail = "malformed CMS signed attribute"
				return res
			}
			rest = next
			attrs = append(attrs, attr)
		}
		wantDigest := computeHash(hashAlgo, primaryCD)
		for _, a := range attrs {
			if a.Type.Equal(oidMessageDigest) {
				var md []byte
				if _, merr := asn1.Unmarshal(a.Values.Bytes, &md); merr != nil || !bytes.Equal(md, wantDigest) {
					res.errDetail = "CMS messageDigest does not match CodeDirectory"
					return res
				}
				digestMatch = true
			}
			if a.Type.Equal(oidAppleCDHashAttr) {
				if len(wantDigest) >= 20 && bytes.Contains(a.Values.Bytes, wantDigest[:20]) {
					digestMatch = true
				}
			}
		}
		if !digestMatch {
			res.errDetail = "CMS messageDigest does not match CodeDirectory"
			return res
		}
		signedData = make([]byte, len(si.SignedAttrs.FullBytes))
		copy(signedData, si.SignedAttrs.FullBytes)
		signedData[0] = 0x31
	}

	if err := verifyRawSignature(leaf, si.SignatureAlgorithm.Algorithm, hashAlgo, signedData, si.Signature); err != nil {
		res.errDetail = "CMS cryptographic signature invalid: " + err.Error()
		return res
	}
	res.sigVerified = true
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		res.errDetail = "signer certificate is outside its current validity window"
		return res
	}

	interPool := x509.NewCertPool()
	for _, c := range certs {
		if c != leaf {
			interPool.AddCert(c)
		}
	}
	rootPool := opt.Roots
	if rootPool == nil {
		var rerr error
		rootPool, rerr = x509.SystemCertPool()
		if rerr != nil {
			rootPool = nil
		}
	}
	if rootPool != nil {
		chains, verr := leaf.Verify(x509.VerifyOptions{
			Intermediates: interPool,
			Roots:         rootPool,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		})
		if verr == nil {
			res.chainVerified = true
			res.appleChain = chainTerminatesAtAppleRoot(chains)
		} else if res.errDetail == "" {
			res.errDetail = "offline trust-chain validation failed"
		}
	}
	return res
}

func matchCMSSignerCertificate(certs []*x509.Certificate, sid asn1.RawValue) *x509.Certificate {
	if sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 && len(sid.Bytes) > 0 {
		for _, c := range certs {
			if ski := certificateSubjectKeyID(c); len(ski) > 0 && bytes.Equal(ski, sid.Bytes) {
				return c
			}
		}
		return nil
	}
	var issuerSerial asn1IssuerAndSerial
	if _, err := asn1.Unmarshal(sid.FullBytes, &issuerSerial); err != nil {
		return nil
	}
	if len(issuerSerial.Issuer.FullBytes) == 0 || len(issuerSerial.SerialNumber.Bytes) == 0 {
		return nil
	}
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, issuerSerial.Issuer.FullBytes) && bytes.Equal(rawIntBytes(issuerSerial.SerialNumber.Bytes), c.SerialNumber.Bytes()) {
			return c
		}
	}
	return nil
}

func certificateHasCodeSigningUsage(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageCodeSigning {
			return true
		}
	}
	return false
}

func certificateSubjectKeyID(cert *x509.Certificate) []byte {
	if cert == nil {
		return nil
	}
	if len(cert.SubjectKeyId) > 0 {
		return cert.SubjectKeyId
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidSubjectKeyID) {
			var ski []byte
			if _, err := asn1.Unmarshal(ext.Value, &ski); err == nil {
				return ski
			}
		}
	}
	return nil
}

func chainTerminatesAtAppleRoot(chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		root := chain[len(chain)-1]
		if _, ok := appleRootSHA256[hex.EncodeToString(sha256Sum(root.Raw))]; ok {
			return true
		}
	}
	return false
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func rawIntBytes(b []byte) []byte {
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

func cmsDigestCryptoHash(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(oidSHA256), oid.Equal(oidSHA256WithRSA), oid.Equal(oidECDSAWithSHA256):
		return crypto.SHA256, true
	case oid.Equal(oidSHA384), oid.Equal(oidSHA384WithRSA), oid.Equal(oidECDSAWithSHA384):
		return crypto.SHA384, true
	case oid.Equal(oidSHA512), oid.Equal(oidSHA512WithRSA), oid.Equal(oidECDSAWithSHA512):
		return crypto.SHA512, true
	case oid.Equal(oidSHA1), oid.Equal(oidSHA1WithRSA), oid.Equal(oidECDSAWithSHA1):
		return crypto.SHA1, true
	default:
		return 0, false
	}
}

func computeHash(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(data)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(data)
		return s[:]
	default:
		s := sha1.Sum(data) // #nosec G401 -- legacy SHA-1 CMS digest verification only
		return s[:]
	}
}

func verifyRawSignature(cert *x509.Certificate, sigOID asn1.ObjectIdentifier, digestAlgo crypto.Hash, data, sig []byte) error {
	h := digestAlgo
	if alt, ok := cmsDigestCryptoHash(sigOID); ok && !sigOID.Equal(oidRSAEncryption) {
		h = alt
	}
	digest := computeHash(h, data)
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(pub, h, digest, sig)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, sig) {
			return errors.New("ECDSA signature mismatch")
		}
		return nil
	default:
		return fmt.Errorf("unsupported CMS public key type %T", pub)
	}
}
