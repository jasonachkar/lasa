package winacl

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestIntegrityLevelHelpers(t *testing.T) {
	cases := []struct {
		lvl  IntegrityLevel
		name string
		sid  string
	}{
		{Untrusted, "untrusted", IntegrityUntrusted},
		{Low, "low", IntegrityLow},
		{Medium, "medium", IntegrityMedium},
		{MediumPlus, "medium_plus", IntegrityMediumPlus},
		{High, "high", IntegrityHigh},
		{System, "system", IntegritySystem},
		{ProtectedProcess, "protected_process", IntegrityProtected},
		{IntegrityLevel(0x2500), "0x2500", "S-1-16-9472"},
	}

	for _, tc := range cases {
		if got := tc.lvl.String(); got != tc.name {
			t.Errorf("IntegrityLevel(%d).String() = %q, want %q", tc.lvl, got, tc.name)
		}
		if got := tc.lvl.SID(); got != tc.sid {
			t.Errorf("IntegrityLevel(%d).SID() = %q, want %q", tc.lvl, got, tc.sid)
		}
		parsed, ok := ParseIntegritySID(tc.sid)
		if !ok || parsed != tc.lvl {
			t.Errorf("ParseIntegritySID(%q) = (%v, %v), want (%v, true)", tc.sid, parsed, ok, tc.lvl)
		}
	}

	for _, bad := range []string{"", "S-1-5-18", "S-1-16-", "S-1-16-4096-1", "S-1-16-notanum", "S-1-16-9999999999999"} {
		if _, ok := ParseIntegritySID(bad); ok {
			t.Errorf("ParseIntegritySID(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestParseSDDL(t *testing.T) {
	t.Run("full_descriptor_with_mandatory_label_and_audit", func(t *testing.T) {
		sddl := `O:SYG:SYD:PAI(D;;FW;;;BG)(A;OICIID;FA;;;SY)(A;OICI;FA;;;BA)(A;OICINPIO;0x1200a9;;;CO)(XA;;FX;;;BU;(WIN://SYSAPPID Contains "Contoso"))S:AI(AU;SAFA;FA;;;WD)(ML;CIOI;NWNRNX;;;HI)`
		sd, err := ParseSDDL(sddl)
		if err != nil {
			t.Fatalf("ParseSDDL failed: %v", err)
		}
		if sd.OwnerSID != LocalSystemSID || sd.GroupSID != LocalSystemSID {
			t.Fatalf("owner/group = %q/%q, want SY/SY", sd.OwnerSID, sd.GroupSID)
		}
		if !sd.DACLPresent || !sd.DACLProtected {
			t.Fatalf("expected DACLPresent=true, DACLProtected=true")
		}
		if len(sd.DACL) != 5 {
			t.Fatalf("len(DACL) = %d, want 5", len(sd.DACL))
		}
		if sd.DACL[0].Type != ACEDeny || sd.DACL[0].SID != GuestsSID || sd.DACL[0].Mask != FileGenericWrite {
			t.Errorf("ace[0] mismatch: %+v", sd.DACL[0])
		}
		if !sd.DACL[1].Inherited || sd.DACL[1].Flags&(ACEFlagObjectInherit|ACEFlagContainerInherit|ACEFlagInherited) == 0 {
			t.Errorf("ace[1] flags mismatch: %+v", sd.DACL[1])
		}
		if !sd.DACL[3].InheritOnly || sd.DACL[3].SID != CreatorOwnerSID || sd.DACL[3].Mask != 0x1200a9 {
			t.Errorf("ace[3] mismatch: %+v", sd.DACL[3])
		}
		if sd.DACL[4].Type != ACECallbackAllow || !strings.Contains(sd.DACL[4].Condition, "Contoso") {
			t.Errorf("ace[4] conditional mismatch: %+v", sd.DACL[4])
		}
		if sd.MandatoryLabel == nil || sd.MandatoryLabel.Level != High || sd.MandatoryLabel.Policy != (MandatoryNoWriteUp|MandatoryNoReadUp|MandatoryNoExecuteUp) {
			t.Fatalf("mandatory label mismatch: %+v", sd.MandatoryLabel)
		}
	})

	t.Run("service_sddl_and_hex_mandatory_policy", func(t *testing.T) {
		sddl := `D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(OA;;KR;;;AU)(OD;;KW;;;WD)(XD;;DC;;;RD;((Member_of {SID(BA)})))S:(ML;;0x1;;;ME)`
		sd, err := ParseSDDL(sddl)
		if err != nil {
			t.Fatalf("ParseSDDL service failed: %v", err)
		}
		if len(sd.DACL) != 7 {
			t.Fatalf("len(DACL) = %d, want 7", len(sd.DACL))
		}
		if sd.DACL[1].Mask&ServiceChangeConfig == 0 || sd.DACL[1].Mask&StandardWriteDAC == 0 {
			t.Errorf("BA service mask missing DC/WD: 0x%08x", sd.DACL[1].Mask)
		}
		if sd.DACL[4].Type != ACEObjectAllow || sd.DACL[5].Type != ACEObjectDeny || sd.DACL[6].Type != ACECallbackDeny {
			t.Errorf("object/callback types mismatch: %+v %+v %+v", sd.DACL[4], sd.DACL[5], sd.DACL[6])
		}
		if sd.MandatoryLabel == nil || sd.MandatoryLabel.Level != Medium || sd.MandatoryLabel.Policy != MandatoryNoWriteUp {
			t.Errorf("mandatory label mismatch: %+v", sd.MandatoryLabel)
		}
	})

	t.Run("null_dacl_vs_empty_dacl", func(t *testing.T) {
		nullSD, err := ParseSDDL("O:BAD:NO_ACCESS_CONTROL")
		if err != nil {
			t.Fatalf("ParseSDDL NO_ACCESS_CONTROL failed: %v", err)
		}
		if nullSD.DACLPresent {
			t.Errorf("expected DACLPresent=false for NO_ACCESS_CONTROL")
		}

		noDSD, err := ParseSDDL("O:BA")
		if err != nil {
			t.Fatalf("ParseSDDL O:BA failed: %v", err)
		}
		if noDSD.DACLPresent {
			t.Errorf("expected DACLPresent=false when D: omitted")
		}

		emptySD, err := ParseSDDL("O:BAD:P")
		if err != nil {
			t.Fatalf("ParseSDDL D:P failed: %v", err)
		}
		if !emptySD.DACLPresent || len(emptySD.DACL) != 0 || !emptySD.DACLProtected {
			t.Errorf("expected empty protected DACL, got %+v", emptySD)
		}

		emptyRightsSD, err := ParseSDDL("D:(A;;;;;S-1-5-21-1-2-3-1001)S:(ML;;;;;LW)(A;;FA;;;BA)")
		if err != nil {
			t.Fatalf("ParseSDDL empty rights failed: %v", err)
		}
		if emptyRightsSD.DACL[0].Mask != 0 || emptyRightsSD.MandatoryLabel.Policy != 0 {
			t.Errorf("expected zero masks, got %+v", emptyRightsSD)
		}
	})

	t.Run("hex_authority_sid_and_all_aliases", func(t *testing.T) {
		sd, err := ParseSDDL("O:S-1-0x5-18G:S-1-5-32-544D:AR(A;;GA;;;OW)(A;;GRGW;;;AC)(A;;GX;;;LS)(A;;KA;;;NS)(A;;KX;;;PU)(A;;SD;;;BO)(A;;WO;;;RM)")
		if err != nil {
			t.Fatalf("ParseSDDL failed: %v", err)
		}
		if sd.OwnerSID != "S-1-0X5-18" || len(sd.DACL) != 7 {
			t.Errorf("unexpected parsed SD: %+v", sd)
		}
	})

	t.Run("error_cases", func(t *testing.T) {
		badInputs := []struct {
			name string
			sddl string
		}{
			{"empty", "   "},
			{"too_large", "D:" + strings.Repeat("(A;;FA;;;SY)", 6000)},
			{"bad_section", "X:BA"},
			{"duplicate_section", "O:BAO:SY"},
			{"empty_owner", "O:G:BA"},
			{"bad_owner_sid", "O:INVALID"},
			{"bad_sid_subauth", "O:S-1-5-abc"},
			{"bad_sid_hex_auth", "O:S-1-0xZZZZ-1"},
			{"bad_sid_dec_auth", "O:S-1-notnum-1"},
			{"too_many_subauth", "O:S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16"},
			{"bad_dacl_flag", "D:Z(A;;FA;;;SY)"},
			{"no_access_control_with_ace", "D:NO_ACCESS_CONTROL(A;;FA;;;SY)"},
			{"garbage_before_ace", "D:P)bad"},
			{"unterminated_paren", "D:(A;;FA;;;SY"},
			{"too_deep_parens", "D:(XA;;FX;;;BU;" + strings.Repeat("(", 40) + strings.Repeat(")", 40) + ")"},
			{"too_few_fields", "D:(A;;FA;SY)"},
			{"sacl_type_in_dacl", "D:(AU;;FA;;;WD)"},
			{"unknown_ace_type", "D:(ZZ;;FA;;;WD)"},
			{"ml_in_dacl", "D:(ML;;NW;;;HI)"},
			{"bad_ace_flags_odd", "D:(A;O;FA;;;SY)"},
			{"unknown_ace_flag", "D:(A;ZZ;FA;;;SY)"},
			{"bad_rights_odd", "D:(A;;F;;;SY)"},
			{"unknown_right", "D:(A;;ZZ;;;SY)"},
			{"bad_hex_rights", "D:(A;;0xZZZZ;;;SY)"},
			{"bad_ml_rights_odd", "S:(ML;;N;;;HI)"},
			{"unknown_ml_right", "S:(ML;;ZZ;;;HI)"},
			{"bad_hex_ml_rights", "S:(ML;;0xZZZZ;;;HI)"},
			{"bad_ml_sid", "S:(ML;;NW;;;BA)"},
			{"missing_cond_expr", "D:(XA;;FX;;;BU)"},
			{"bad_ace_sid", "D:(A;;FA;;;NOPE)"},
			{"too_many_aces", "D:" + strings.Repeat("(A;;FA;;;SY)", MaxACECount+1)},
		}

		for _, tc := range badInputs {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := ParseSDDL(tc.sddl); err == nil {
					t.Errorf("ParseSDDL(%s) succeeded, expected error", tc.name)
				}
			})
		}
	})
}

// Helper to construct real Windows self-relative binary SECURITY_DESCRIPTORs for testing.
func encodeBinarySID(authority uint64, subs ...uint32) []byte {
	buf := make([]byte, 8+4*len(subs))
	buf[0] = 1
	buf[1] = byte(len(subs))
	for i := 0; i < 6; i++ {
		buf[7-i] = byte(authority >> (8 * i))
	}
	for i, s := range subs {
		binary.LittleEndian.PutUint32(buf[8+4*i:12+4*i], s)
	}
	return buf
}

func encodeBinaryACE(aceType, flags uint8, mask uint32, sid []byte, extra []byte) []byte {
	size := 8 + len(sid) + len(extra)
	buf := make([]byte, size)
	buf[0] = aceType
	buf[1] = flags
	binary.LittleEndian.PutUint16(buf[2:4], uint16(size))
	binary.LittleEndian.PutUint32(buf[4:8], mask)
	copy(buf[8:], sid)
	copy(buf[8+len(sid):], extra)
	return buf
}

func encodeBinaryObjectACE(aceType, flags uint8, mask uint32, objFlags uint32, guids []byte, sid []byte, extra []byte) []byte {
	size := 12 + len(guids) + len(sid) + len(extra)
	buf := make([]byte, size)
	buf[0] = aceType
	buf[1] = flags
	binary.LittleEndian.PutUint16(buf[2:4], uint16(size))
	binary.LittleEndian.PutUint32(buf[4:8], mask)
	binary.LittleEndian.PutUint32(buf[8:12], objFlags)
	copy(buf[12:], guids)
	copy(buf[12+len(guids):], sid)
	copy(buf[12+len(guids)+len(sid):], extra)
	return buf
}

func encodeBinaryACL(rev uint8, aces ...[]byte) []byte {
	total := 8
	for _, a := range aces {
		total += len(a)
	}
	buf := make([]byte, total)
	buf[0] = rev
	binary.LittleEndian.PutUint16(buf[2:4], uint16(total))
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(aces)))
	pos := 8
	for _, a := range aces {
		copy(buf[pos:], a)
		pos += len(a)
	}
	return buf
}

func encodeBinarySD(control uint16, owner, group, sacl, dacl []byte) []byte {
	buf := make([]byte, 20)
	buf[0] = 1
	binary.LittleEndian.PutUint16(buf[2:4], control)
	appendPart := func(offsetPos int, data []byte) {
		if data == nil {
			return
		}
		binary.LittleEndian.PutUint32(buf[offsetPos:offsetPos+4], uint32(len(buf)))
		buf = append(buf, data...)
	}
	appendPart(4, owner)
	appendPart(8, group)
	appendPart(12, sacl)
	appendPart(16, dacl)
	return buf
}

func TestParseBinarySD(t *testing.T) {
	sySID := encodeBinarySID(5, 18)
	baSID := encodeBinarySID(5, 32, 544)
	buSID := encodeBinarySID(5, 32, 545)
	hiSID := encodeBinarySID(16, 0x3000)

	t.Run("full_binary_sd_with_all_ace_types", func(t *testing.T) {
		dacl := encodeBinaryACL(4,
			encodeBinaryACE(binACEAccessDenied, ACEFlagInherited, FileWriteData, buSID, nil),
			encodeBinaryACE(binACEAccessAllowed, ACEFlagObjectInherit|ACEFlagContainerInherit, FileAllAccess, baSID, nil),
			encodeBinaryACE(binACEAccessAllowedCallback, 0, FileExecute, buSID, []byte{0x61, 0x72, 0x74, 0x78}),
			encodeBinaryACE(binACEAccessDeniedCallback, 0, StandardDelete, buSID, nil),
			encodeBinaryObjectACE(binACEAccessAllowedObject, 0, KeyRead, binObjectTypePresent|binInheritedObjectTypePresent, make([]byte, 32), buSID, nil),
			encodeBinaryObjectACE(binACEAccessDeniedObject, 0, KeyWrite, binObjectTypePresent, make([]byte, 16), buSID, nil),
			encodeBinaryObjectACE(binACEAccessAllowedCallbackObject, 0, KeyQueryValue, 0, nil, buSID, make([]byte, 40)),
			encodeBinaryObjectACE(binACEAccessDeniedCallbackObject, 0, KeySetValue, 0, nil, buSID, []byte{0x01}),
		)
		sacl := encodeBinaryACL(2,
			encodeBinaryACE(binACESystemAudit, 0, FileAllAccess, buSID, nil),
			encodeBinaryACE(binACEAccessAllowed, 0, FileReadData, buSID, nil), // ignored in SACL
			encodeBinaryACE(binACESystemMandatoryLabel, 0, MandatoryNoWriteUp|MandatoryNoReadUp, hiSID, nil),
		)
		raw := encodeBinarySD(seSelfRelative|seDACLPresent|seDACLProtected|seSACLPresent, sySID, baSID, sacl, dacl)

		sd, err := ParseBinarySD(raw)
		if err != nil {
			t.Fatalf("ParseBinarySD failed: %v", err)
		}
		if sd.OwnerSID != LocalSystemSID || sd.GroupSID != AdministratorsSID {
			t.Fatalf("owner/group = %q/%q", sd.OwnerSID, sd.GroupSID)
		}
		if !sd.DACLPresent || !sd.DACLProtected || len(sd.DACL) != 8 {
			t.Fatalf("DACL mismatch: present=%v protected=%v len=%d", sd.DACLPresent, sd.DACLProtected, len(sd.DACL))
		}
		if !sd.DACL[0].Inherited || sd.DACL[0].Type != ACEDeny {
			t.Errorf("ace[0] mismatch: %+v", sd.DACL[0])
		}
		if sd.DACL[2].Type != ACECallbackAllow || !strings.HasPrefix(sd.DACL[2].Condition, "binary:") {
			t.Errorf("ace[2] mismatch: %+v", sd.DACL[2])
		}
		if sd.DACL[3].Type != ACECallbackDeny || sd.DACL[3].Condition != "callback" {
			t.Errorf("ace[3] mismatch: %+v", sd.DACL[3])
		}
		if sd.DACL[4].Type != ACEObjectAllow || sd.DACL[5].Type != ACEObjectDeny {
			t.Errorf("ace[4..5] mismatch: %+v %+v", sd.DACL[4], sd.DACL[5])
		}
		if sd.MandatoryLabel == nil || sd.MandatoryLabel.Level != High || sd.MandatoryLabel.Policy != (MandatoryNoWriteUp|MandatoryNoReadUp) {
			t.Fatalf("mandatory label mismatch: %+v", sd.MandatoryLabel)
		}
	})

	t.Run("null_vs_empty_binary_dacl", func(t *testing.T) {
		nullRaw := encodeBinarySD(seSelfRelative|seDACLPresent, sySID, nil, nil, nil)
		nullSD, err := ParseBinarySD(nullRaw)
		if err != nil {
			t.Fatalf("ParseBinarySD null DACL failed: %v", err)
		}
		if nullSD.DACLPresent {
			t.Errorf("expected DACLPresent=false when OffsetDacl==0")
		}

		emptyDACL := encodeBinaryACL(2)
		emptyRaw := encodeBinarySD(seSelfRelative|seDACLPresent, sySID, nil, nil, emptyDACL)
		emptySD, err := ParseBinarySD(emptyRaw)
		if err != nil {
			t.Fatalf("ParseBinarySD empty DACL failed: %v", err)
		}
		if !emptySD.DACLPresent || len(emptySD.DACL) != 0 {
			t.Errorf("expected empty DACL present, got %+v", emptySD)
		}
	})

	t.Run("binary_sd_error_cases", func(t *testing.T) {
		// Too short
		if _, err := ParseBinarySD(make([]byte, 19)); err == nil {
			t.Error("expected error for short binary SD")
		}
		// Too large
		if _, err := ParseBinarySD(make([]byte, MaxBinarySDBytes+1)); err == nil {
			t.Error("expected error for oversized binary SD")
		}
		// Bad revision
		badRev := make([]byte, 20)
		badRev[0] = 2
		binary.LittleEndian.PutUint16(badRev[2:4], seSelfRelative)
		if _, err := ParseBinarySD(badRev); err == nil {
			t.Error("expected error for bad revision")
		}
		// Not self-relative
		notSR := make([]byte, 20)
		notSR[0] = 1
		if _, err := ParseBinarySD(notSR); err == nil {
			t.Error("expected error for non-self-relative SD")
		}
		// Bad owner offset
		badOwner := encodeBinarySD(seSelfRelative, nil, nil, nil, nil)
		binary.LittleEndian.PutUint32(badOwner[4:8], 5)
		if _, err := ParseBinarySD(badOwner); err == nil {
			t.Error("expected error for invalid owner offset")
		}
		// Bad group SID (truncated)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative, nil, []byte{1, 1, 0, 0}, nil, nil)); err == nil {
			t.Error("expected error for truncated group SID")
		}
		// Bad SID revision
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative, []byte{2, 0, 0, 0, 0, 0, 0, 5}, nil, nil, nil)); err == nil {
			t.Error("expected error for bad SID revision")
		}
		// Too many SID subauthorities
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative, []byte{1, 16, 0, 0, 0, 0, 0, 5}, nil, nil, nil)); err == nil {
			t.Error("expected error for >15 subauthorities")
		}
		// Truncated SID subauthorities
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative, []byte{1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0}, nil, nil, nil)); err == nil {
			t.Error("expected error for truncated SID subauthorities")
		}
		// Bad DACL offset
		badDaclOff := encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, nil)
		binary.LittleEndian.PutUint32(badDaclOff[16:20], 999)
		if _, err := ParseBinarySD(badDaclOff); err == nil {
			t.Error("expected error for out-of-bounds DACL offset")
		}
		// Bad ACL revision
		badACLRev := encodeBinaryACL(9)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, badACLRev)); err == nil {
			t.Error("expected error for bad ACL revision")
		}
		// Bad ACL size
		badACLSize := make([]byte, 8)
		badACLSize[0] = 2
		binary.LittleEndian.PutUint16(badACLSize[2:4], 100)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, badACLSize)); err == nil {
			t.Error("expected error for ACL size out of bounds")
		}
		// Too many ACEs
		manyACEs := make([]byte, 8)
		manyACEs[0] = 2
		binary.LittleEndian.PutUint16(manyACEs[2:4], 8)
		binary.LittleEndian.PutUint16(manyACEs[4:6], MaxACECount+1)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, manyACEs)); err == nil {
			t.Error("expected error for >MaxACECount")
		}
		// Truncated ACE header
		truncACEHdr := make([]byte, 10)
		truncACEHdr[0] = 2
		binary.LittleEndian.PutUint16(truncACEHdr[2:4], 10)
		binary.LittleEndian.PutUint16(truncACEHdr[4:6], 1)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, truncACEHdr)); err == nil {
			t.Error("expected error for truncated ACE header")
		}
		// ACE size out of bounds
		badACESize := make([]byte, 12)
		badACESize[0] = 2
		binary.LittleEndian.PutUint16(badACESize[2:4], 12)
		binary.LittleEndian.PutUint16(badACESize[4:6], 1)
		binary.LittleEndian.PutUint16(badACESize[10:12], 40)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, badACESize)); err == nil {
			t.Error("expected error for ACE size out of bounds")
		}
		// SACL-only ACE in DACL
		auditInDacl := encodeBinaryACL(2, encodeBinaryACE(binACESystemAudit, 0, FileReadData, buSID, nil))
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, auditInDacl)); err == nil {
			t.Error("expected error for audit ACE in DACL")
		}
		// Mandatory label in DACL
		mlInDacl := encodeBinaryACL(2, encodeBinaryACE(binACESystemMandatoryLabel, 0, MandatoryNoWriteUp, hiSID, nil))
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, mlInDacl)); err == nil {
			t.Error("expected error for mandatory label in DACL")
		}
		// Unknown binary ACE type
		unkACE := encodeBinaryACL(2, encodeBinaryACE(0xFE, 0, FileReadData, buSID, nil))
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, unkACE)); err == nil {
			t.Error("expected error for unknown ACE type")
		}
		// Truncated ACE mask (size 6)
		truncMask := []byte{binACEAccessAllowed, 0, 6, 0, 0, 0}
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, encodeBinaryACL(2, truncMask))); err == nil {
			t.Error("expected error for truncated ACE mask")
		}
		// Truncated object ACE flags (size 10)
		truncObj := []byte{binACEAccessAllowedObject, 0, 10, 0, 0, 0, 0, 0, 0, 0}
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, encodeBinaryACL(4, truncObj))); err == nil {
			t.Error("expected error for truncated object ACE")
		}
		// Object ACE GUIDs exceed ACE size
		badObjGUID := make([]byte, 16)
		badObjGUID[0] = binACEAccessAllowedObject
		binary.LittleEndian.PutUint16(badObjGUID[2:4], 16)
		binary.LittleEndian.PutUint32(badObjGUID[8:12], binObjectTypePresent)
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, encodeBinaryACL(4, badObjGUID))); err == nil {
			t.Error("expected error for object ACE GUIDs exceeding ACE size")
		}
		// Bad SID inside ACE
		badACESID := encodeBinaryACL(2, encodeBinaryACE(binACEAccessAllowed, 0, FileReadData, []byte{9, 0, 0, 0, 0, 0, 0, 5}, nil))
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seDACLPresent, nil, nil, nil, badACESID)); err == nil {
			t.Error("expected error for bad SID in ACE")
		}
		// Bad SACL mandatory label SID
		badMLSACL := encodeBinaryACL(2, encodeBinaryACE(binACESystemMandatoryLabel, 0, MandatoryNoWriteUp, baSID, nil))
		if _, err := ParseBinarySD(encodeBinarySD(seSelfRelative|seSACLPresent, nil, nil, badMLSACL, nil)); err == nil {
			t.Error("expected error for non-integrity mandatory label SID in SACL")
		}
		// Bad SACL offset
		badSaclOff := encodeBinarySD(seSelfRelative|seSACLPresent, nil, nil, nil, nil)
		binary.LittleEndian.PutUint32(badSaclOff[12:16], 999)
		if _, err := ParseBinarySD(badSaclOff); err == nil {
			t.Error("expected error for bad SACL offset")
		}
	})
}

func TestMapGenericRights(t *testing.T) {
	if got := MapGenericRights(ObjectFile, GenericRead|GenericWrite|GenericExecute); got != (FileGenericRead | FileGenericWrite | FileGenericExecute) {
		t.Errorf("file generic map = 0x%08x", got)
	}
	if got := MapGenericRights(ObjectDirectory, GenericAll); got != FileAllAccess {
		t.Errorf("dir generic all = 0x%08x", got)
	}
	if got := MapGenericRights(ObjectRegistryKey, GenericRead|GenericWrite|GenericExecute|GenericAll); got != KeyAllAccess {
		t.Errorf("registry generic map = 0x%08x", got)
	}
	if got := MapGenericRights(ObjectService, GenericRead|GenericWrite|GenericExecute|GenericAll); got != ServiceAllAccess {
		t.Errorf("service generic map = 0x%08x", got)
	}
	if got := MapGenericRights(ObjectType("invalid"), GenericRead); got != GenericRead {
		t.Errorf("unknown object type should preserve mask, got 0x%08x", got)
	}
}

func TestEvaluateMatrix(t *testing.T) {
	stdTok := StandardUserToken()

	t.Run("conservative_unknown_inputs", func(t *testing.T) {
		sd, _ := ParseSDDL("D:(A;;FA;;;WD)")
		if d := Evaluate(stdTok, sd, ObjectFile, 0); d.Outcome != Unknown {
			t.Errorf("zero mask = %v, want Unknown", d.Outcome)
		}
		if d := Evaluate(stdTok, sd, ObjectType("bogus"), FileReadData); d.Outcome != Unknown {
			t.Errorf("bogus objType = %v, want Unknown", d.Outcome)
		}
		if d := Evaluate(Token{}, sd, ObjectFile, FileReadData); d.Outcome != Unknown {
			t.Errorf("empty token = %v, want Unknown", d.Outcome)
		}
		if d := Evaluate(stdTok, sd, ObjectFile, MaximumAllowed); d.Outcome != Unknown {
			t.Errorf("MaximumAllowed = %v, want Unknown", d.Outcome)
		}
	})

	t.Run("mandatory_integrity_control", func(t *testing.T) {
		// Everyone has Full Control in DACL, but object is High with NO_WRITE_UP/NO_READ_UP/NO_EXECUTE_UP.
		sdWrite, _ := ParseSDDL("D:(A;;FA;;;WD)S:(ML;;NW;;;HI)")
		d := Evaluate(stdTok, sdWrite, ObjectFile, FileWriteData)
		if d.Outcome != Deny || !d.MandatoryBlocked {
			t.Errorf("MIC NO_WRITE_UP = %+v, want Deny+MandatoryBlocked", d)
		}
		// Read should still succeed with NO_WRITE_UP only.
		if d := Evaluate(stdTok, sdWrite, ObjectFile, FileReadData); d.Outcome != Allow {
			t.Errorf("MIC read with NW only = %+v, want Allow", d)
		}

		// High integrity token passes MIC.
		highTok := stdTok
		highTok.Integrity = High
		if d := Evaluate(highTok, sdWrite, ObjectFile, FileWriteData); d.Outcome != Allow {
			t.Errorf("High token vs High object = %+v, want Allow", d)
		}

		// Registry NO_READ_UP and Service NO_EXECUTE_UP.
		sdReg, _ := ParseSDDL("D:(A;;KA;;;WD)S:(ML;;NR;;;HI)")
		if d := Evaluate(stdTok, sdReg, ObjectRegistryKey, KeyQueryValue); d.Outcome != Deny || !d.MandatoryBlocked {
			t.Errorf("Registry MIC NO_READ_UP = %+v", d)
		}
		sdSvc, _ := ParseSDDL("D:(A;;GA;;;WD)S:(ML;;NX;;;HI)")
		if d := Evaluate(stdTok, sdSvc, ObjectService, ServiceStart); d.Outcome != Deny || !d.MandatoryBlocked {
			t.Errorf("Service MIC NO_EXECUTE_UP = %+v", d)
		}
	})

	t.Run("null_dacl_vs_empty_dacl", func(t *testing.T) {
		nullSD := SecurityDescriptor{DACLPresent: false}
		d := Evaluate(stdTok, nullSD, ObjectFile, FileWriteData)
		if d.Outcome != Allow || !d.NullDACL {
			t.Errorf("null DACL = %+v, want Allow+NullDACL", d)
		}
		// ACCESS_SYSTEM_SECURITY still requires SeSecurityPrivilege even with NULL DACL.
		if d := Evaluate(stdTok, nullSD, ObjectFile, AccessSystemSecurity); d.Outcome != Deny || !d.NullDACL {
			t.Errorf("null DACL + SACL access without priv = %+v, want Deny", d)
		}
		secTok := stdTok
		secTok.Privileges = []PrivilegeEntry{{Name: PrivSeSecurity, Enabled: true}}
		if d := Evaluate(secTok, nullSD, ObjectFile, AccessSystemSecurity); d.Outcome != Allow || d.ViaPrivilege != PrivSeSecurity {
			t.Errorf("null DACL + SACL access with SeSecurityPrivilege = %+v", d)
		}

		emptySD := SecurityDescriptor{DACLPresent: true, DACL: []ACE{}}
		if d := Evaluate(stdTok, emptySD, ObjectFile, FileReadData); d.Outcome != Deny || d.NullDACL {
			t.Errorf("empty DACL = %+v, want Deny", d)
		}
	})

	t.Run("explicit_deny_before_allow_and_inherit_only", func(t *testing.T) {
		sd, _ := ParseSDDL("D:(A;IO;FA;;;WD)(D;;FW;;;BU)(A;;FA;;;WD)")
		// InheritOnly Allow is skipped; Deny FW for BU blocks FileWriteData; FileReadData still allowed by WD!
		if d := Evaluate(stdTok, sd, ObjectFile, FileWriteData); d.Outcome != Deny {
			t.Errorf("Deny before Allow = %+v, want Deny", d)
		}
		if d := Evaluate(stdTok, sd, ObjectFile, FileReadData); d.Outcome != Allow {
			t.Errorf("Read allowed after FW deny = %+v, want Allow", d)
		}
		// MandatoryLabel ACE misplaced in DACL struct directly is safely ignored.
		sd.DACL = append([]ACE{{Type: ACEMandatoryLabel, SID: IntegrityHigh, Mask: MandatoryNoWriteUp}, {Type: ACEAllow, SID: WorldSID, Mask: 0}}, sd.DACL...)
		if d := Evaluate(stdTok, sd, ObjectFile, FileReadData); d.Outcome != Allow {
			t.Errorf("Read with skipped zero-mask/ML ACE = %+v, want Allow", d)
		}
	})

	t.Run("uac_split_token_deny_only_and_disabled_groups", func(t *testing.T) {
		splitTok := Token{
			UserSID:    "S-1-5-21-1-2-3-1001",
			Integrity:  Medium,
			SplitToken: true,
			Elevated:   false,
			Groups: []GroupEntry{
				{SID: AdministratorsSID, Enabled: false, DenyOnly: true}, // UAC filtered admin group
				{SID: PowerUsersSID, Enabled: false, DenyOnly: false},    // Completely disabled group
				{SID: UsersSID, Enabled: true, DenyOnly: false},
			},
		}

		// Administrators Allow does NOT grant access to UAC DenyOnly Administrators!
		sdAdminAllow, _ := ParseSDDL("D:(A;;FA;;;BA)(A;;FR;;;BU)")
		if d := Evaluate(splitTok, sdAdminAllow, ObjectFile, FileWriteData); d.Outcome != Deny {
			t.Errorf("UAC DenyOnly BA matched Allow: %+v", d)
		}
		if d := Evaluate(splitTok, sdAdminAllow, ObjectFile, FileReadData); d.Outcome != Allow {
			t.Errorf("UAC token BU read = %+v, want Allow", d)
		}

		// Administrators Deny DOES match UAC DenyOnly Administrators!
		sdAdminDeny, _ := ParseSDDL("D:(D;;FR;;;BA)(A;;FR;;;BU)")
		if d := Evaluate(splitTok, sdAdminDeny, ObjectFile, FileReadData); d.Outcome != Deny {
			t.Errorf("UAC DenyOnly BA failed to match Deny: %+v", d)
		}

		// Disabled group matches NEITHER Allow NOR Deny!
		sdDisabledAllow, _ := ParseSDDL("D:(A;;FA;;;PU)")
		if d := Evaluate(splitTok, sdDisabledAllow, ObjectFile, FileReadData); d.Outcome != Deny {
			t.Errorf("disabled group matched Allow: %+v", d)
		}
		sdDisabledDeny, _ := ParseSDDL("D:(D;;FR;;;PU)(A;;FR;;;BU)")
		if d := Evaluate(splitTok, sdDisabledDeny, ObjectFile, FileReadData); d.Outcome != Allow {
			t.Errorf("disabled group matched Deny: %+v", d)
		}
	})

	t.Run("owner_implicit_vs_owner_rights", func(t *testing.T) {
		ownerTok := Token{
			UserSID:   "S-1-5-21-1-2-3-1001",
			Integrity: Medium,
			Groups: []GroupEntry{
				{SID: AdministratorsSID, Enabled: true, Owner: true},
			},
		}

		// Without OWNER_RIGHTS, owner implicitly gets READ_CONTROL and WRITE_DAC even on empty DACL.
		sdEmptyOwned := SecurityDescriptor{
			OwnerSID:    ownerTok.UserSID,
			DACLPresent: true,
			DACL:        []ACE{},
		}
		if d := Evaluate(ownerTok, sdEmptyOwned, ObjectFile, StandardReadControl|StandardWriteDAC); d.Outcome != Allow {
			t.Errorf("owner implicit READ_CONTROL|WRITE_DAC = %+v, want Allow", d)
		}
		if d := Evaluate(ownerTok, sdEmptyOwned, ObjectFile, FileWriteData); d.Outcome != Deny {
			t.Errorf("owner FileWriteData on empty DACL = %+v, want Deny", d)
		}

		// Group with Owner=true also satisfies ownership.
		sdGroupOwned := SecurityDescriptor{
			OwnerSID:    AdministratorsSID,
			DACLPresent: true,
			DACL:        []ACE{},
		}
		if d := Evaluate(ownerTok, sdGroupOwned, ObjectFile, StandardWriteDAC); d.Outcome != Allow {
			t.Errorf("group owner implicit WRITE_DAC = %+v, want Allow", d)
		}

		// With OWNER_RIGHTS (S-1-3-4) granting only RC, implicit WRITE_DAC is suppressed!
		sdOwnerRights, _ := ParseSDDL("O:S-1-5-21-1-2-3-1001D:(A;IO;FA;;;OW)(A;;RC;;;OW)")
		if d := Evaluate(ownerTok, sdOwnerRights, ObjectFile, StandardReadControl); d.Outcome != Allow {
			t.Errorf("OWNER_RIGHTS RC = %+v, want Allow", d)
		}
		if d := Evaluate(ownerTok, sdOwnerRights, ObjectFile, StandardWriteDAC); d.Outcome != Deny {
			t.Errorf("OWNER_RIGHTS suppressed WRITE_DAC = %+v, want Deny", d)
		}
	})

	t.Run("restricted_token_dual_check", func(t *testing.T) {
		restrictedTok := StandardUserToken()
		restrictedTok.RestrictedSIDs = []string{RestrictedCodeSID}

		// Primary (Users) allowed, but RestrictedSIDs (S-1-5-12) NOT allowed -> Deny!
		sdOnlyUsers, _ := ParseSDDL("D:(A;;FR;;;BU)")
		if d := Evaluate(restrictedTok, sdOnlyUsers, ObjectFile, FileReadData); d.Outcome != Deny {
			t.Errorf("restricted token without RC ACE = %+v, want Deny", d)
		}

		// Both Primary (Users) AND RestrictedSIDs (S-1-5-12) allowed -> Allow!
		sdBoth, _ := ParseSDDL("D:(A;;FR;;;BU)(A;;FR;;;RC)")
		if d := Evaluate(restrictedTok, sdBoth, ObjectFile, FileReadData); d.Outcome != Allow {
			t.Errorf("restricted token with both ACEs = %+v, want Allow", d)
		}

		// Primary denied, Restricted allowed -> Deny!
		sdPrimaryDenied, _ := ParseSDDL("D:(D;;FR;;;BU)(A;;FR;;;RC)")
		if d := Evaluate(restrictedTok, sdPrimaryDenied, ObjectFile, FileReadData); d.Outcome != Deny {
			t.Errorf("restricted token primary denied = %+v, want Deny", d)
		}

		// Conditional in restricted pass -> Conditional!
		sdCondRestricted, _ := ParseSDDL(`D:(A;;FR;;;BU)(XA;;FR;;;RC;(WIN://TEST == 1))`)
		if d := Evaluate(restrictedTok, sdCondRestricted, ObjectFile, FileReadData); d.Outcome != Conditional {
			t.Errorf("restricted token conditional = %+v, want Conditional", d)
		}
	})

	t.Run("appcontainer_and_capabilities", func(t *testing.T) {
		capSID := "S-1-15-3-1"
		appTok := Token{
			UserSID:      "S-1-5-21-1-2-3-1001",
			Integrity:    Low,
			AppContainer: true,
			Capabilities: []string{capSID},
		}
		sdApp, _ := ParseSDDL("D:(A;;FR;;;AC)(A;;FW;;;S-1-15-3-1)")
		if d := Evaluate(appTok, sdApp, ObjectFile, FileReadData|FileWriteData); d.Outcome != Allow {
			t.Errorf("AppContainer allow = %+v, want Allow", d)
		}
		sdAppDeny, _ := ParseSDDL("D:(D;;FR;;;AC)(D;;FW;;;S-1-15-3-1)(A;;FA;;;WD)")
		if d := Evaluate(appTok, sdAppDeny, ObjectFile, FileReadData); d.Outcome != Deny {
			t.Errorf("AppContainer AC deny = %+v, want Deny", d)
		}
		if d := Evaluate(appTok, sdAppDeny, ObjectFile, FileWriteData); d.Outcome != Deny {
			t.Errorf("AppContainer cap deny = %+v, want Deny", d)
		}
	})

	t.Run("conditional_callback_aces", func(t *testing.T) {
		// Conditional Allow alone -> Conditional
		sdCondAllow, _ := ParseSDDL(`D:(XA;;FW;;;BU;(WIN://TEST == 1))`)
		if d := Evaluate(stdTok, sdCondAllow, ObjectFile, FileWriteData); d.Outcome != Conditional {
			t.Errorf("XA allow = %+v, want Conditional", d)
		}
		// Conditional Allow that doesn't cover requested bit -> Deny
		if d := Evaluate(stdTok, sdCondAllow, ObjectFile, StandardWriteDAC); d.Outcome != Deny {
			t.Errorf("XA non-covering = %+v, want Deny", d)
		}
		// Conditional Deny before Allow -> Conditional
		sdCondDeny, _ := ParseSDDL(`D:(XD;;FW;;;BU;(WIN://TEST == 1))(A;;FW;;;BU)`)
		if d := Evaluate(stdTok, sdCondDeny, ObjectFile, FileWriteData); d.Outcome != Conditional {
			t.Errorf("XD before A = %+v, want Conditional", d)
		}
		// Conditional Allow before explicit Deny -> Conditional
		sdCondAllowThenDeny, _ := ParseSDDL(`D:(XA;;FW;;;BU;(WIN://TEST == 1))(D;;FW;;;BU)`)
		if d := Evaluate(stdTok, sdCondAllowThenDeny, ObjectFile, FileWriteData); d.Outcome != Conditional {
			t.Errorf("XA before D = %+v, want Conditional", d)
		}
	})

	t.Run("privileged_paths_via_privilege", func(t *testing.T) {
		sdAdminOnly, _ := ParseSDDL("O:SYD:P(A;;FA;;;SY)")

		// SeTakeOwnershipPrivilege grants WRITE_OWNER
		takeOwnTok := StandardUserToken()
		takeOwnTok.Privileges = []PrivilegeEntry{{Name: PrivSeTakeOwnership, Enabled: true}}
		d := Evaluate(takeOwnTok, sdAdminOnly, ObjectFile, StandardWriteOwner)
		if d.Outcome != Allow || d.ViaPrivilege != PrivSeTakeOwnership {
			t.Errorf("SeTakeOwnership = %+v", d)
		}
		// Disabled privilege does NOT grant access.
		takeOwnTok.Privileges[0].Enabled = false
		if d := Evaluate(takeOwnTok, sdAdminOnly, ObjectFile, StandardWriteOwner); d.Outcome != Deny {
			t.Errorf("disabled SeTakeOwnership = %+v, want Deny", d)
		}

		// SeBackupPrivilege grants read on files & registry keys.
		backupTok := StandardUserToken()
		backupTok.Privileges = []PrivilegeEntry{{Name: PrivSeBackup, Enabled: true}}
		if d := Evaluate(backupTok, sdAdminOnly, ObjectFile, FileReadData); d.Outcome != Allow || d.ViaPrivilege != PrivSeBackup {
			t.Errorf("SeBackup file = %+v", d)
		}
		sdRegAdmin, _ := ParseSDDL("O:SYD:P(A;;KA;;;SY)")
		if d := Evaluate(backupTok, sdRegAdmin, ObjectRegistryKey, KeyQueryValue); d.Outcome != Allow || d.ViaPrivilege != PrivSeBackup {
			t.Errorf("SeBackup reg = %+v", d)
		}

		// SeRestorePrivilege grants write/modify/DACL on files & registry keys.
		restoreTok := StandardUserToken()
		restoreTok.Privileges = []PrivilegeEntry{{Name: PrivSeRestore, Enabled: true}}
		if d := Evaluate(restoreTok, sdAdminOnly, ObjectFile, FileWriteData|StandardWriteDAC); d.Outcome != Allow || d.ViaPrivilege != PrivSeRestore {
			t.Errorf("SeRestore file = %+v", d)
		}
		if d := Evaluate(restoreTok, sdRegAdmin, ObjectRegistryKey, KeySetValue); d.Outcome != Allow || d.ViaPrivilege != PrivSeRestore {
			t.Errorf("SeRestore reg = %+v", d)
		}

		// SeSecurityPrivilege grants ACCESS_SYSTEM_SECURITY.
		secTok := StandardUserToken()
		secTok.Privileges = []PrivilegeEntry{{Name: PrivSeSecurity, Enabled: true}}
		if d := Evaluate(secTok, sdAdminOnly, ObjectFile, AccessSystemSecurity); d.Outcome != Allow || d.ViaPrivilege != PrivSeSecurity {
			t.Errorf("SeSecurity = %+v", d)
		}
	})
}

func TestNonAdminHelpers(t *testing.T) {
	// File writable only via FileWriteData (NOT WRITE_DAC) must still return Allow!
	sdPartialWrite, _ := ParseSDDL("O:SYD:P(A;;FA;;;SY)(A;;0x2;;;BU)")
	if d := NonAdminCanModify(sdPartialWrite, ObjectFile); d.Outcome != Allow || d.GrantedMask&FileWriteData == 0 {
		t.Errorf("NonAdminCanModify partial write = %+v, want Allow", d)
	}

	// Hardened file: SY + BA full, BU read+exec only -> Deny.
	sdHardenedFile, _ := ParseSDDL("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)")
	if d := NonAdminCanModify(sdHardenedFile, ObjectFile); d.Outcome != Deny {
		t.Errorf("NonAdminCanModify hardened file = %+v, want Deny", d)
	}

	// Unknown object type -> Unknown.
	if d := NonAdminCanModify(sdHardenedFile, ObjectType("unknown")); d.Outcome != Unknown {
		t.Errorf("NonAdminCanModify unknown = %+v, want Unknown", d)
	}

	// Conditional modification -> Conditional.
	sdCondFile, _ := ParseSDDL(`O:SYD:P(A;;FA;;;SY)(XA;;FW;;;BU;(WIN://X == 1))`)
	if d := NonAdminCanModify(sdCondFile, ObjectFile); d.Outcome != Conditional {
		t.Errorf("NonAdminCanModify conditional = %+v, want Conditional", d)
	}

	// Registry key writable by Authenticated Users.
	sdWeakReg, _ := ParseSDDL("O:SYD:P(A;;KA;;;SY)(A;;KW;;;AU)")
	if d := NonAdminCanModify(sdWeakReg, ObjectRegistryKey); d.Outcome != Allow {
		t.Errorf("NonAdminCanModify weak reg = %+v, want Allow", d)
	}

	// Service modifiable by Everyone (DC = SERVICE_CHANGE_CONFIG).
	sdWeakSvc, _ := ParseSDDL("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;DC;;;WD)")
	if d := NonAdminCanModifyService(sdWeakSvc); d.Outcome != Allow {
		t.Errorf("NonAdminCanModifyService weak = %+v, want Allow", d)
	}
	sdHardSvc, _ := ParseSDDL("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;BU)")
	if d := NonAdminCanModifyService(sdHardSvc); d.Outcome != Deny {
		t.Errorf("NonAdminCanModifyService hardened = %+v, want Deny", d)
	}

	// NonAdminCanModifyPath: target hardened, but ancestor directory writable by Users!
	sdWeakDir, _ := ParseSDDL("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BU)")
	sdHardDir, _ := ParseSDDL("O:SYD:P(A;;FA;;;SY)(A;;FRFX;;;BU)")
	if d := NonAdminCanModifyPath([]SecurityDescriptor{sdHardDir, sdWeakDir}, sdHardenedFile, false); d.Outcome != Allow {
		t.Errorf("NonAdminCanModifyPath writable ancestor = %+v, want Allow", d)
	}
	if d := NonAdminCanModifyPath([]SecurityDescriptor{sdHardDir}, sdHardenedFile, false); d.Outcome != Deny {
		t.Errorf("NonAdminCanModifyPath all hardened = %+v, want Deny", d)
	}
	if d := NonAdminCanModifyPath([]SecurityDescriptor{sdHardDir}, sdWeakDir, true); d.Outcome != Allow {
		t.Errorf("NonAdminCanModifyPath writable dir target = %+v, want Allow", d)
	}
	if d := NonAdminCanModifyPath([]SecurityDescriptor{sdCondFile}, sdHardenedFile, false); d.Outcome != Conditional {
		t.Errorf("NonAdminCanModifyPath conditional ancestor = %+v, want Conditional", d)
	}
	if d := NonAdminCanModifyPath([]SecurityDescriptor{sdHardDir}, sdCondFile, false); d.Outcome != Conditional {
		t.Errorf("NonAdminCanModifyPath conditional target = %+v, want Conditional", d)
	}
}
