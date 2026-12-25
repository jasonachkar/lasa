package darwin

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- Apple CodeDirectory hashType=1 legacy SHA-1 verification only
	"crypto/sha256"
	"crypto/x509"
	"debug/macho"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Additional Apple Code Signing slot and hash-type constants (<Security/CSCommon.h>).
const (
	CSSlotCodeDirectory  uint32 = 0
	CSSlotInfoSlot       uint32 = 1 // special slot -1
	CSSlotResourceDir    uint32 = 3 // special slot -3 (CodeResources)
	CSSlotEntitlements   uint32 = 5 // special slot -5
	CSSlotCMSSignature   uint32 = 0x10000
	CSSlotStapledTicket  uint32 = 0x10001

	CSHashTypeSHA1           uint8 = 1
	CSHashTypeSHA256         uint8 = 2
	CSHashTypeSHA256Trunc    uint8 = 3
	CSHashTypeSHA384         uint8 = 4
)

// SignatureVerification separates signature presence, cryptographic CodeDirectory
// page-hash integrity, bundle CodeResources seal integrity, signer chain markers,
// and local stapled notarization ticket evidence. Online revocation and online
// notarization checks are NEVER performed during offline scanning.
type SignatureVerification struct {
	Path                      string   `json:"path"`
	SignaturePresent          bool     `json:"signature_present"`
	CodeHashesValid           bool     `json:"code_hashes_valid"`
	CodeHashesChecked         int      `json:"code_hashes_checked"`
	ResourceSealPresent       bool     `json:"resource_seal_present"`
	ResourceSealValid         bool     `json:"resource_seal_valid"`
	InfoPlistSealValid        bool     `json:"info_plist_seal_valid"`
	AdHoc                     bool     `json:"ad_hoc"`
	LinkerSigned              bool     `json:"linker_signed"`
	CMSSigned                 bool     `json:"cms_signed"`
	SigningID                 string   `json:"signing_id,omitempty"`
	TeamID                    string   `json:"team_id,omitempty"`
	HashAlgorithm             string   `json:"hash_algorithm,omitempty"`
	SignerSubjects            []string `json:"signer_subjects,omitempty"`
	AppleIssuedChain          bool     `json:"apple_issued_chain,omitempty"`
	StapledTicketPresent      bool     `json:"stapled_ticket_present"`
	OnlineRevocationChecked   bool     `json:"online_revocation_checked"`   // Always false in offline mode.
	OnlineNotarizationChecked bool     `json:"online_notarization_checked"` // Always false in offline mode.
	Detail                    string   `json:"detail,omitempty"`
}

// VerifyMachOSignature verifies embedded LC_CODE_SIGNATURE CodeDirectory page
// hashes and optional bundle seal files (Info.plist, Contents/_CodeSignature/CodeResources)
// strictly read-only and offline in pure Go (zero CGO, zero subprocesses).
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
	if st.Size() < 28 || st.Size() > MaxMachOSize {
		return v, fmt.Errorf("file size %d outside Mach-O bounds", st.Size())
	}

	sliceOff, sliceSize, mf, err := openPrimaryMachOSlice(f, st.Size())
	if err != nil {
		return v, err
	}
	sr := io.NewSectionReader(f, sliceOff, sliceSize)
	blob, found := extractCodeSigBlob(mf, sr, sliceSize)
	if !found {
		v.Detail = "no embedded LC_CODE_SIGNATURE load command"
		return v, nil
	}

	v, err = verifySuperBlob(v, sr, blob, bundleRoot)
	if err != nil {
		return v, err
	}
	return v, nil
}

func openPrimaryMachOSlice(r io.ReaderAt, size int64) (int64, int64, *macho.File, error) {
	var magicBuf [4]byte
	if _, err := r.ReadAt(magicBuf[:], 0); err != nil {
		return 0, 0, nil, err
	}
	magicBE := binary.BigEndian.Uint32(magicBuf[:])
	if magicBE == macho.MagicFat || magicBE == 0xcafebabf {
		ff, err := macho.NewFatFile(r)
		if err != nil {
			return 0, 0, nil, err
		}
		if len(ff.Arches) == 0 {
			return 0, 0, nil, errors.New("fat Mach-O contains no slices")
		}
		// Prefer arm64 slice when present, otherwise first slice.
		chosen := ff.Arches[0]
		for _, a := range ff.Arches {
			if a.Cpu == macho.CpuArm64 {
				chosen = a
				break
			}
		}
		if int64(chosen.Offset)+int64(chosen.Size) > size {
			return 0, 0, nil, errors.New("fat slice out of bounds")
		}
		return int64(chosen.Offset), int64(chosen.Size), chosen.File, nil
	}
	mf, err := macho.NewFile(r)
	if err != nil {
		return 0, 0, nil, err
	}
	return 0, size, mf, nil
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
				cms := sub[8:]
				v.CMSSigned = true
				subjects, appleChain := parseCMSSignerSubjects(cms)
				v.SignerSubjects = subjects
				v.AppleIssuedChain = appleChain
			}
		case CSSlotStapledTicket:
			if len(sub) > 8 {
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

	if err := verifyCodeDirectoryHashes(&v, sr, primaryCD, bundleRoot); err != nil {
		v.Detail = err.Error()
		return v, nil
	}

	// Check local stapled notarization ticket file inside app bundle if not embedded.
	if !v.StapledTicketPresent && bundleRoot != "" {
		for _, rel := range []string{"Contents/CodeResources", "Contents/_CodeSignature/CodeResources"} {
			if raw, err := os.ReadFile(filepath.Join(bundleRoot, rel)); err == nil && bytes.Contains(raw, []byte("s8ch")) { // #nosec G304
				v.StapledTicketPresent = true
				break
			}
		}
		if raw, err := os.ReadFile(filepath.Join(bundleRoot, "Contents", "CodeSignature")); err == nil && bytes.HasPrefix(raw, []byte("s8ch")) { // #nosec G304
			v.StapledTicketPresent = true
		}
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
				if raw, err := os.ReadFile(filepath.Join(bundleRoot, "Contents", "Info.plist")); err == nil { // #nosec G304
					v.InfoPlistSealValid = bytes.Equal(digestBytes(hashType, hashSize, raw), exp)
				}
			}
		}
		if nSpecialSlots >= CSSlotResourceDir && uint64(hashOff) >= uint64(CSSlotResourceDir)*uint64(hashSize) {
			slotOff := int(hashOff) - int(CSSlotResourceDir)*hashSize
			exp := cd[slotOff : slotOff+hashSize]
			if !isAllZero(exp) {
				v.ResourceSealPresent = true
				if raw, err := os.ReadFile(filepath.Join(bundleRoot, "Contents", "_CodeSignature", "CodeResources")); err == nil { // #nosec G304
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

// parseCMSSignerSubjects extracts X.509 certificate subjects from a PKCS#7/CMS
// SignedData blob purely offline without performing CRL/OCSP revocation checks.
func parseCMSSignerSubjects(cms []byte) ([]string, bool) {
	// Parse outer ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(cms, &ci); err != nil || len(ci.Content.Bytes) == 0 {
		return nil, false
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(sd.Certificates.Bytes) == 0 {
		return nil, false
	}
	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil || len(certs) == 0 {
		return nil, false
	}
	var subjects []string
	appleIssued := false
	for _, c := range certs {
		if c.Subject.CommonName != "" {
			subjects = append(subjects, c.Subject.CommonName)
		}
		cn := strings.ToLower(c.Subject.CommonName)
		if strings.Contains(cn, "apple root ca") || strings.Contains(cn, "apple worldwide developer relations") || strings.Contains(cn, "developer id certification authority") {
			appleIssued = true
		}
	}
	return subjects, appleIssued
}
