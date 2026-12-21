package winacl

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// MaxSDDLBytes caps SDDL input length to bound parsing work and memory.
	MaxSDDLBytes = 64 * 1024
	// MaxBinarySDBytes caps binary SECURITY_DESCRIPTOR input length.
	MaxBinarySDBytes = 256 * 1024
	// MaxACECount caps total ACEs parsed from a single DACL or SACL.
	MaxACECount = 1024
	// MaxSIDSubAuthorities is the Windows architectural limit (SID_MAX_SUB_AUTHORITIES).
	MaxSIDSubAuthorities = 15
	// maxCondParenDepth caps parenthesis nesting inside conditional ACE clauses.
	maxCondParenDepth = 32
)

// Binary SECURITY_DESCRIPTOR control bits (MS-DTYP 2.4.6).
const (
	seDACLPresent   uint16 = 0x0004
	seSACLPresent   uint16 = 0x0010
	seDACLProtected uint16 = 0x1000
	seSelfRelative  uint16 = 0x8000
)

// Binary ACE type constants (winnt.h / MS-DTYP 2.4.4.1).
const (
	binACEAccessAllowed               uint8 = 0x00
	binACEAccessDenied                uint8 = 0x01
	binACESystemAudit                 uint8 = 0x02
	binACESystemAlarm                 uint8 = 0x03
	binACEAccessAllowedObject         uint8 = 0x05
	binACEAccessDeniedObject          uint8 = 0x06
	binACESystemAuditObject           uint8 = 0x07
	binACESystemAlarmObject           uint8 = 0x08
	binACEAccessAllowedCallback       uint8 = 0x09
	binACEAccessDeniedCallback        uint8 = 0x0A
	binACEAccessAllowedCallbackObject uint8 = 0x0B
	binACEAccessDeniedCallbackObject  uint8 = 0x0C
	binACESystemAuditCallback         uint8 = 0x0D
	binACESystemAlarmCallback         uint8 = 0x0E
	binACESystemAuditCallbackObject   uint8 = 0x0F
	binACESystemAlarmCallbackObject   uint8 = 0x10
	binACESystemMandatoryLabel        uint8 = 0x11
	binACESystemResourceAttribute     uint8 = 0x12
	binACESystemScopedPolicyID        uint8 = 0x13
	binACESystemProcessTrustLabel     uint8 = 0x14
)

// Binary object ACE flags.
const (
	binObjectTypePresent          uint32 = 0x00000001
	binInheritedObjectTypePresent uint32 = 0x00000002
)

// sddlSIDAliases maps standard SDDL two-letter SID abbreviations to canonical SIDs.
var sddlSIDAliases = map[string]string{
	"SY": LocalSystemSID,
	"BA": AdministratorsSID,
	"BU": UsersSID,
	"WD": WorldSID,
	"AU": AuthenticatedUsersSID,
	"LS": LocalServiceSID,
	"NS": NetworkServiceSID,
	"CO": CreatorOwnerSID,
	"CG": CreatorGroupSID,
	"OW": OwnerRightsSID,
	"AC": AllAppPackagesSID,
	"UD": AllRestrictedAppPkgSID,
	"LW": IntegrityLow,
	"ME": IntegrityMedium,
	"MP": IntegrityMediumPlus,
	"HI": IntegrityHigh,
	"SI": IntegritySystem,
	"IU": InteractiveSID,
	"SU": ServiceSID,
	"BG": GuestsSID,
	"PU": PowerUsersSID,
	"BO": BackupOperatorsSID,
	"RD": RemoteDesktopUsersSID,
	"RM": RemoteManagementUsersSID,
	"AN": AnonymousSID,
	"PS": SelfSID,
	"RC": RestrictedCodeSID,
	"NU": "S-1-5-2",
	"AO": "S-1-5-32-548",
	"SO": "S-1-5-32-549",
	"PO": "S-1-5-32-550",
	"RE": "S-1-5-32-552",
	"NO": "S-1-5-32-556",
	"MU": "S-1-5-32-558",
	"LU": "S-1-5-32-559",
}

// sddlRights maps standard SDDL 2-character access right tokens to bitmasks.
var sddlRights = map[string]uint32{
	"GA": GenericAll,
	"GR": GenericRead,
	"GW": GenericWrite,
	"GX": GenericExecute,

	"SD": StandardDelete,
	"RC": StandardReadControl,
	"WD": StandardWriteDAC,
	"WO": StandardWriteOwner,

	"FA": FileAllAccess,
	"FR": FileGenericRead,
	"FW": FileGenericWrite,
	"FX": FileGenericExecute,

	"KA": KeyAllAccess,
	"KR": KeyRead,
	"KW": KeyWrite,
	"KX": KeyExecute,

	// Directory Service and Service Control Manager specific rights.
	"CC": 0x00000001, // ServiceQueryConfig / ADS_RIGHT_DS_CREATE_CHILD
	"DC": 0x00000002, // ServiceChangeConfig / ADS_RIGHT_DS_DELETE_CHILD
	"LC": 0x00000004, // ServiceQueryStatus / ADS_RIGHT_ACTRL_DS_LIST
	"SW": 0x00000008, // ServiceEnumerateDependents / ADS_RIGHT_DS_SELF
	"RP": 0x00000010, // ServiceStart / ADS_RIGHT_DS_READ_PROP
	"WP": 0x00000020, // ServiceStop / ADS_RIGHT_DS_WRITE_PROP
	"DT": 0x00000040, // ServicePauseContinue / ADS_RIGHT_DS_DELETE_TREE
	"LO": 0x00000080, // ServiceInterrogate / ADS_RIGHT_DS_LIST_OBJECT
	"CR": 0x00000100, // ServiceUserDefinedControl / ADS_RIGHT_DS_CONTROL_ACCESS
}

// sddlMandatoryRights maps SDDL mandatory label policy tokens.
var sddlMandatoryRights = map[string]uint32{
	"NW": MandatoryNoWriteUp,
	"NR": MandatoryNoReadUp,
	"NX": MandatoryNoExecuteUp,
}

// ParseSDDL parses a Windows Security Descriptor Definition Language (SDDL)
// string into a normalized SecurityDescriptor with strict length and ACE bounds.
func ParseSDDL(s string) (SecurityDescriptor, error) {
	if len(s) > MaxSDDLBytes {
		return SecurityDescriptor{}, fmt.Errorf("winacl: SDDL exceeds maximum size of %d bytes", MaxSDDLBytes)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return SecurityDescriptor{}, errors.New("winacl: empty SDDL string")
	}

	var sd SecurityDescriptor
	seenSections := make(map[byte]bool, 4)
	pos := 0

	for pos < len(s) {
		if pos+2 > len(s) || s[pos+1] != ':' || !isSDDLSection(s[pos]) {
			return SecurityDescriptor{}, fmt.Errorf("winacl: unexpected SDDL token at offset %d", pos)
		}
		sec := s[pos]
		if seenSections[sec] {
			return SecurityDescriptor{}, fmt.Errorf("winacl: duplicate SDDL section marker %c", sec)
		}
		seenSections[sec] = true
		pos += 2

		switch sec {
		case 'O', 'G':
			end := findNextSDDLSection(s, pos)
			sidToken := strings.TrimSpace(s[pos:end])
			sid, err := parseSDDLSID(sidToken)
			if err != nil {
				return SecurityDescriptor{}, fmt.Errorf("winacl: invalid %c: SID: %w", sec, err)
			}
			if sec == 'O' {
				sd.OwnerSID = sid
			} else {
				sd.GroupSID = sid
			}
			pos = end

		case 'D', 'S':
			flags, nextPos, err := parseSDDLACLFlags(s, pos)
			if err != nil {
				return SecurityDescriptor{}, fmt.Errorf("winacl: invalid %c: flags: %w", sec, err)
			}
			pos = nextPos

			aces, nextPos, err := parseSDDLACEList(s, pos, sec == 'S')
			if err != nil {
				return SecurityDescriptor{}, fmt.Errorf("winacl: invalid %c: ACL: %w", sec, err)
			}
			pos = nextPos

			if sec == 'D' {
				if flags.noAccessControl {
					if len(aces) > 0 {
						return SecurityDescriptor{}, errors.New("winacl: D:NO_ACCESS_CONTROL cannot contain ACEs")
					}
					sd.DACLPresent = false
					sd.DACL = nil
				} else {
					sd.DACLPresent = true
					sd.DACLProtected = flags.protected
					if aces == nil {
						aces = []ACE{}
					}
					sd.DACL = aces
				}
			} else {
				for _, ace := range aces {
					if ace.Type == ACEMandatoryLabel {
						lvl, ok := ParseIntegritySID(ace.SID)
						if !ok {
							return SecurityDescriptor{}, fmt.Errorf("winacl: invalid mandatory label SID %q", ace.SID)
						}
						sd.MandatoryLabel = &MandatoryLabel{
							Level:  lvl,
							Policy: ace.Mask,
							SID:    ace.SID,
						}
					}
				}
			}
		}
	}

	return sd, nil
}

type sddlACLFlags struct {
	protected       bool
	noAccessControl bool
}

func isSDDLSection(b byte) bool {
	return b == 'O' || b == 'G' || b == 'D' || b == 'S'
}

func findNextSDDLSection(s string, start int) int {
	for i := start; i+1 < len(s); i++ {
		if s[i+1] == ':' && isSDDLSection(s[i]) {
			return i
		}
	}
	return len(s)
}

func parseSDDLACLFlags(s string, start int) (sddlACLFlags, int, error) {
	var out sddlACLFlags
	end := start
	for end < len(s) {
		if s[end] == '(' {
			break
		}
		if end+1 < len(s) && s[end+1] == ':' && isSDDLSection(s[end]) {
			break
		}
		end++
	}
	raw := strings.TrimSpace(s[start:end])
	if raw == "" {
		return out, end, nil
	}
	if raw == "NO_ACCESS_CONTROL" {
		out.noAccessControl = true
		return out, end, nil
	}
	i := 0
	for i < len(raw) {
		switch {
		case raw[i] == 'P':
			out.protected = true
			i++
		case strings.HasPrefix(raw[i:], "AI") || strings.HasPrefix(raw[i:], "AR"):
			i += 2
		default:
			return sddlACLFlags{}, start, fmt.Errorf("unrecognized ACL flag near %q", raw[i:])
		}
	}
	return out, end, nil
}

func parseSDDLACEList(s string, start int, isSACL bool) ([]ACE, int, error) {
	var aces []ACE
	pos := start
	for pos < len(s) {
		if pos+1 < len(s) && s[pos+1] == ':' && isSDDLSection(s[pos]) {
			break
		}
		if s[pos] != '(' {
			return nil, pos, fmt.Errorf("expected '(' at offset %d", pos)
		}
		if len(aces) >= MaxACECount {
			return nil, pos, fmt.Errorf("ACE count exceeds maximum of %d", MaxACECount)
		}
		closeIdx, err := findMatchingParen(s, pos)
		if err != nil {
			return nil, pos, err
		}
		body := s[pos+1 : closeIdx]
		ace, keep, err := parseSDDLACE(body, isSACL)
		if err != nil {
			return nil, pos, err
		}
		if keep {
			aces = append(aces, ace)
		}
		pos = closeIdx + 1
	}
	return aces, pos, nil
}

func findMatchingParen(s string, openIdx int) (int, error) {
	depth := 0
	inQuotes := false
	for i := openIdx; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if inQuotes {
			continue
		}
		if c == '(' {
			depth++
			if depth > maxCondParenDepth {
				return -1, errors.New("parenthesis nesting depth exceeded")
			}
		} else if c == ')' {
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return -1, errors.New("unterminated ACE parenthesis")
}

func parseSDDLACE(body string, isSACL bool) (ACE, bool, error) {
	// Standard ACEs have 6 fields separated by ';'; conditional ACEs have a 7th field.
	parts := strings.SplitN(body, ";", 7)
	if len(parts) < 6 {
		return ACE{}, false, fmt.Errorf("ACE has %d fields, expected at least 6", len(parts))
	}

	rawType := strings.TrimSpace(parts[0])
	rawFlags := strings.TrimSpace(parts[1])
	rawRights := strings.TrimSpace(parts[2])
	rawSID := strings.TrimSpace(parts[5])
	var rawCond string
	if len(parts) == 7 {
		rawCond = strings.TrimSpace(parts[6])
	}

	var aceType ACEType
	isMandatory := false
	switch rawType {
	case "A":
		aceType = ACEAllow
	case "D":
		aceType = ACEDeny
	case "XA":
		aceType = ACECallbackAllow
	case "XD":
		aceType = ACECallbackDeny
	case "OA":
		aceType = ACEObjectAllow
	case "OD":
		aceType = ACEObjectDeny
	case "ML":
		aceType = ACEMandatoryLabel
		isMandatory = true
	case "AU", "AL", "OU", "OL", "XU", "SP", "RA", "TL", "ZA":
		if isSACL {
			return ACE{}, false, nil
		}
		return ACE{}, false, fmt.Errorf("SACL-only ACE type %q in DACL", rawType)
	default:
		return ACE{}, false, fmt.Errorf("unknown ACE type %q", rawType)
	}

	if !isSACL && isMandatory {
		return ACE{}, false, errors.New("mandatory label ACE is only valid in S: section")
	}
	if isSACL && !isMandatory {
		return ACE{}, false, nil
	}

	flags, err := parseSDDLACEFlags(rawFlags)
	if err != nil {
		return ACE{}, false, err
	}

	var mask uint32
	if isMandatory {
		mask, err = parseSDDLMandatoryRights(rawRights)
	} else {
		mask, err = parseSDDLRights(rawRights)
	}
	if err != nil {
		return ACE{}, false, err
	}

	sid, err := parseSDDLSID(rawSID)
	if err != nil {
		return ACE{}, false, err
	}

	if (aceType == ACECallbackAllow || aceType == ACECallbackDeny) && rawCond == "" {
		return ACE{}, false, fmt.Errorf("conditional ACE %q missing condition expression", rawType)
	}

	return ACE{
		Type:        aceType,
		Flags:       flags,
		Mask:        mask,
		SID:         sid,
		Inherited:   flags&ACEFlagInherited != 0,
		InheritOnly: flags&ACEFlagInheritOnly != 0,
		Condition:   rawCond,
	}, true, nil
}

func parseSDDLACEFlags(raw string) (uint8, error) {
	if raw == "" {
		return 0, nil
	}
	if len(raw)%2 != 0 {
		return 0, fmt.Errorf("malformed ACE flags %q", raw)
	}
	var flags uint8
	for i := 0; i < len(raw); i += 2 {
		tok := raw[i : i+2]
		switch tok {
		case "OI":
			flags |= ACEFlagObjectInherit
		case "CI":
			flags |= ACEFlagContainerInherit
		case "NP":
			flags |= ACEFlagNoPropagateInherit
		case "IO":
			flags |= ACEFlagInheritOnly
		case "ID":
			flags |= ACEFlagInherited
		case "SA", "FA":
			// Audit flags accepted for compatibility; not used in DACL/ML evaluation.
		default:
			return 0, fmt.Errorf("unknown ACE flag %q", tok)
		}
	}
	return flags, nil
}

func parseSDDLRights(raw string) (uint32, error) {
	if raw == "" {
		return 0, nil
	}
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
		v, err := strconv.ParseUint(raw[2:], 16, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid hex rights %q: %w", raw, err)
		}
		return uint32(v), nil
	}
	if len(raw)%2 != 0 {
		return 0, fmt.Errorf("malformed SDDL rights %q", raw)
	}
	var mask uint32
	for i := 0; i < len(raw); i += 2 {
		tok := raw[i : i+2]
		bit, ok := sddlRights[tok]
		if !ok {
			return 0, fmt.Errorf("unknown SDDL right %q", tok)
		}
		mask |= bit
	}
	return mask, nil
}

func parseSDDLMandatoryRights(raw string) (uint32, error) {
	if raw == "" {
		return 0, nil
	}
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
		v, err := strconv.ParseUint(raw[2:], 16, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid hex mandatory policy %q: %w", raw, err)
		}
		return uint32(v), nil
	}
	if len(raw)%2 != 0 {
		return 0, fmt.Errorf("malformed mandatory policy %q", raw)
	}
	var mask uint32
	for i := 0; i < len(raw); i += 2 {
		tok := raw[i : i+2]
		bit, ok := sddlMandatoryRights[tok]
		if !ok {
			return 0, fmt.Errorf("unknown mandatory policy token %q", tok)
		}
		mask |= bit
	}
	return mask, nil
}

// sddlRelativeSIDAliases are SDDL short codes for well-known accounts whose
// numeric SID is relative to the local machine (RID 500/501 under the
// machine's own S-1-5-21-<a>-<b>-<c> domain identifier), unlike every entry
// in sddlSIDAliases above, which is a fixed, universal SID. We cannot resolve
// the real machine identifier from string parsing alone, so these map to a
// clearly sentinel placeholder (an all-zero sub-authority triplet no real
// Windows machine ever has) that keeps parsing honest: a real native oracle
// run (internal/authz/winacl/oracle_windows_test.go) surfaced "LA" in a real
// DACL ACE on GitHub's windows-latest runner and ParseSDDL failed outright
// with "unrecognized SID". Any caller comparing this placeholder against a
// genuinely resolved SID will correctly fail to match -- the safe failure
// direction -- rather than this silently claiming a concrete identity.
var sddlRelativeSIDAliases = map[string]uint32{
	"LA": 500, // Local Administrator account (not the Administrators group, "BA")
	"LG": 501, // Local Guest account (not the Guests group, "BG")
}

func parseSDDLSID(tok string) (string, error) {
	if tok == "" {
		return "", errors.New("empty SID")
	}
	if sid, ok := sddlSIDAliases[tok]; ok {
		return sid, nil
	}
	if rid, ok := sddlRelativeSIDAliases[tok]; ok {
		return fmt.Sprintf("S-1-5-21-0-0-0-%d", rid), nil
	}
	if err := validateSIDString(tok); err != nil {
		return "", err
	}
	return strings.ToUpper(tok), nil
}

func validateSIDString(s string) error {
	up := strings.ToUpper(s)
	if !strings.HasPrefix(up, "S-1-") {
		return fmt.Errorf("unrecognized SID %q", s)
	}
	parts := strings.Split(up[4:], "-")
	if len(parts) < 1 {
		return fmt.Errorf("incomplete SID %q", s)
	}
	if len(parts)-1 > MaxSIDSubAuthorities {
		return fmt.Errorf("SID %q exceeds %d subauthorities", s, MaxSIDSubAuthorities)
	}
	// First component is the 48-bit Identifier Authority (decimal or 0x hex).
	auth := parts[0]
	if strings.HasPrefix(auth, "0X") {
		v, err := strconv.ParseUint(auth[2:], 16, 48)
		if err != nil || v > (1<<48)-1 {
			return fmt.Errorf("invalid SID authority in %q", s)
		}
	} else {
		v, err := strconv.ParseUint(auth, 10, 48)
		if err != nil || v > (1<<48)-1 {
			return fmt.Errorf("invalid SID authority in %q", s)
		}
	}
	for _, sub := range parts[1:] {
		if _, err := strconv.ParseUint(sub, 10, 32); err != nil {
			return fmt.Errorf("invalid SID subauthority %q in %q", sub, s)
		}
	}
	return nil
}

// ParseBinarySD parses a Windows self-relative binary SECURITY_DESCRIPTOR
// (as returned by GetNamedSecurityInfo and QueryServiceObjectSecurity) into a
// normalized SecurityDescriptor with strict bounds and overflow checks.
func ParseBinarySD(raw []byte) (SecurityDescriptor, error) {
	if len(raw) < 20 {
		return SecurityDescriptor{}, fmt.Errorf("winacl: binary SD too short (%d bytes, need >= 20)", len(raw))
	}
	if len(raw) > MaxBinarySDBytes {
		return SecurityDescriptor{}, fmt.Errorf("winacl: binary SD exceeds maximum size of %d bytes", MaxBinarySDBytes)
	}

	revision := raw[0]
	if revision != 1 {
		return SecurityDescriptor{}, fmt.Errorf("winacl: unsupported binary SD revision %d", revision)
	}
	control := binary.LittleEndian.Uint16(raw[2:4])
	if control&seSelfRelative == 0 {
		return SecurityDescriptor{}, errors.New("winacl: binary SD is not self-relative")
	}

	offsetOwner := binary.LittleEndian.Uint32(raw[4:8])
	offsetGroup := binary.LittleEndian.Uint32(raw[8:12])
	offsetSacl := binary.LittleEndian.Uint32(raw[12:16])
	offsetDacl := binary.LittleEndian.Uint32(raw[16:20])

	var sd SecurityDescriptor

	if offsetOwner != 0 {
		sid, _, err := parseBinarySIDAt(raw, offsetOwner)
		if err != nil {
			return SecurityDescriptor{}, fmt.Errorf("winacl: invalid binary owner SID: %w", err)
		}
		sd.OwnerSID = sid
	}
	if offsetGroup != 0 {
		sid, _, err := parseBinarySIDAt(raw, offsetGroup)
		if err != nil {
			return SecurityDescriptor{}, fmt.Errorf("winacl: invalid binary group SID: %w", err)
		}
		sd.GroupSID = sid
	}

	if control&seDACLPresent != 0 && offsetDacl != 0 {
		aces, err := parseBinaryACLAt(raw, offsetDacl, false)
		if err != nil {
			return SecurityDescriptor{}, fmt.Errorf("winacl: invalid binary DACL: %w", err)
		}
		sd.DACLPresent = true
		sd.DACLProtected = control&seDACLProtected != 0
		if aces == nil {
			aces = []ACE{}
		}
		sd.DACL = aces
	}

	if control&seSACLPresent != 0 && offsetSacl != 0 {
		aces, err := parseBinaryACLAt(raw, offsetSacl, true)
		if err != nil {
			return SecurityDescriptor{}, fmt.Errorf("winacl: invalid binary SACL: %w", err)
		}
		for _, ace := range aces {
			if ace.Type == ACEMandatoryLabel {
				lvl, ok := ParseIntegritySID(ace.SID)
				if !ok {
					return SecurityDescriptor{}, fmt.Errorf("winacl: invalid binary mandatory label SID %q", ace.SID)
				}
				sd.MandatoryLabel = &MandatoryLabel{
					Level:  lvl,
					Policy: ace.Mask,
					SID:    ace.SID,
				}
			}
		}
	}

	return sd, nil
}

func parseBinarySIDAt(raw []byte, offset uint32) (string, int, error) {
	if offset < 20 || uint64(offset) >= uint64(len(raw)) {
		return "", 0, fmt.Errorf("SID offset %d out of bounds", offset)
	}
	return parseBinarySID(raw[offset:])
}

func parseBinarySID(buf []byte) (string, int, error) {
	if len(buf) < 8 {
		return "", 0, errors.New("truncated binary SID header")
	}
	rev := buf[0]
	if rev != 1 {
		return "", 0, fmt.Errorf("unsupported binary SID revision %d", rev)
	}
	subCount := int(buf[1])
	if subCount > MaxSIDSubAuthorities {
		return "", 0, fmt.Errorf("binary SID subauthority count %d exceeds %d", subCount, MaxSIDSubAuthorities)
	}
	totalLen := 8 + subCount*4
	if len(buf) < totalLen {
		return "", 0, errors.New("truncated binary SID subauthorities")
	}

	var authority uint64
	for i := 2; i < 8; i++ {
		authority = (authority << 8) | uint64(buf[i])
	}

	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(authority, 10))
	for i := 0; i < subCount; i++ {
		sub := binary.LittleEndian.Uint32(buf[8+i*4 : 12+i*4])
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(sub), 10))
	}
	return sb.String(), totalLen, nil
}

func parseBinaryACLAt(raw []byte, offset uint32, isSACL bool) ([]ACE, error) {
	if offset < 20 || uint64(offset)+8 > uint64(len(raw)) {
		return nil, fmt.Errorf("ACL offset %d out of bounds", offset)
	}
	aclBuf := raw[offset:]
	aclRev := aclBuf[0]
	if aclRev != 2 && aclRev != 4 {
		return nil, fmt.Errorf("unsupported ACL revision %d", aclRev)
	}
	aclSize := int(binary.LittleEndian.Uint16(aclBuf[2:4]))
	aceCount := int(binary.LittleEndian.Uint16(aclBuf[4:6]))
	if aclSize < 8 || aclSize > len(aclBuf) {
		return nil, fmt.Errorf("ACL size %d out of bounds (available %d)", aclSize, len(aclBuf))
	}
	if aceCount > MaxACECount {
		return nil, fmt.Errorf("ACL ACE count %d exceeds maximum %d", aceCount, MaxACECount)
	}

	aces := make([]ACE, 0, aceCount)
	cursor := 8
	for i := 0; i < aceCount; i++ {
		if cursor+4 > aclSize {
			return nil, fmt.Errorf("truncated ACE header at index %d", i)
		}
		rawType := aclBuf[cursor]
		rawFlags := aclBuf[cursor+1]
		aceSize := int(binary.LittleEndian.Uint16(aclBuf[cursor+2 : cursor+4]))
		if aceSize < 4 || cursor+aceSize > aclSize {
			return nil, fmt.Errorf("ACE %d size %d out of ACL bounds", i, aceSize)
		}
		aceSlice := aclBuf[cursor : cursor+aceSize]
		cursor += aceSize

		ace, keep, err := parseBinaryACE(rawType, rawFlags, aceSlice, isSACL)
		if err != nil {
			return nil, fmt.Errorf("ACE %d: %w", i, err)
		}
		if keep {
			aces = append(aces, ace)
		}
	}
	return aces, nil
}

func parseBinaryACE(rawType, rawFlags uint8, aceSlice []byte, isSACL bool) (ACE, bool, error) {
	var aceType ACEType
	var isObject bool
	var isCallback bool
	var isMandatory bool

	switch rawType {
	case binACEAccessAllowed:
		aceType = ACEAllow
	case binACEAccessDenied:
		aceType = ACEDeny
	case binACEAccessAllowedObject:
		aceType = ACEObjectAllow
		isObject = true
	case binACEAccessDeniedObject:
		aceType = ACEObjectDeny
		isObject = true
	case binACEAccessAllowedCallback:
		aceType = ACECallbackAllow
		isCallback = true
	case binACEAccessDeniedCallback:
		aceType = ACECallbackDeny
		isCallback = true
	case binACEAccessAllowedCallbackObject:
		aceType = ACECallbackAllow
		isObject = true
		isCallback = true
	case binACEAccessDeniedCallbackObject:
		aceType = ACECallbackDeny
		isObject = true
		isCallback = true
	case binACESystemMandatoryLabel:
		aceType = ACEMandatoryLabel
		isMandatory = true
	case binACESystemAudit, binACESystemAlarm,
		binACESystemAuditObject, binACESystemAlarmObject,
		binACESystemAuditCallback, binACESystemAlarmCallback,
		binACESystemAuditCallbackObject, binACESystemAlarmCallbackObject,
		binACESystemResourceAttribute, binACESystemScopedPolicyID,
		binACESystemProcessTrustLabel:
		if isSACL {
			return ACE{}, false, nil
		}
		return ACE{}, false, fmt.Errorf("SACL-only binary ACE type 0x%02x in DACL", rawType)
	default:
		return ACE{}, false, fmt.Errorf("unknown binary ACE type 0x%02x", rawType)
	}

	if !isSACL && isMandatory {
		return ACE{}, false, errors.New("mandatory label ACE in DACL")
	}
	if isSACL && !isMandatory {
		return ACE{}, false, nil
	}

	if len(aceSlice) < 8 {
		return ACE{}, false, errors.New("truncated ACE access mask")
	}
	mask := binary.LittleEndian.Uint32(aceSlice[4:8])
	sidOffset := 8

	if isObject {
		if len(aceSlice) < 12 {
			return ACE{}, false, errors.New("truncated object ACE flags")
		}
		objFlags := binary.LittleEndian.Uint32(aceSlice[8:12])
		sidOffset = 12
		if objFlags&binObjectTypePresent != 0 {
			sidOffset += 16
		}
		if objFlags&binInheritedObjectTypePresent != 0 {
			sidOffset += 16
		}
		if sidOffset >= len(aceSlice) {
			return ACE{}, false, errors.New("object ACE GUIDs exceed ACE size")
		}
	}

	sid, sidLen, err := parseBinarySID(aceSlice[sidOffset:])
	if err != nil {
		return ACE{}, false, err
	}

	var cond string
	if isCallback {
		appData := aceSlice[sidOffset+sidLen:]
		if len(appData) > 0 {
			limit := len(appData)
			if limit > 32 {
				limit = 32
			}
			cond = "binary:" + hex.EncodeToString(appData[:limit])
		} else {
			cond = "callback"
		}
	}

	return ACE{
		Type:        aceType,
		Flags:       rawFlags,
		Mask:        mask,
		SID:         sid,
		Inherited:   rawFlags&ACEFlagInherited != 0,
		InheritOnly: rawFlags&ACEFlagInheritOnly != 0,
		Condition:   cond,
	}, true, nil
}
