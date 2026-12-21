package winacl

import "testing"

func FuzzParseSDDL(f *testing.F) {
	seeds := []string{
		"",
		"O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)S:(ML;CIOI;NW;;;HI)",
		"D:NO_ACCESS_CONTROL",
		"D:P",
		`D:(XA;;FX;;;BU;(WIN://SYSAPPID Contains "App"))`,
		"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)",
		"O:S-1-5-21-3623811015-3361044348-30300820-1013D:(D;;FW;;;WD)(A;;0x1200a9;;;AU)",
		"D:(A;IO;FA;;;CO)(A;;RC;;;OW)",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		sd, err := ParseSDDL(input)
		if err != nil {
			return
		}
		// Any successfully parsed SD must evaluate deterministically without panicking.
		_ = Evaluate(StandardUserToken(), sd, ObjectFile, FileReadData|FileWriteData)
		_ = NonAdminCanModify(sd, ObjectFile)
	})
}

func FuzzParseBinarySD(f *testing.F) {
	sySID := encodeBinarySID(5, 18)
	baSID := encodeBinarySID(5, 32, 544)
	hiSID := encodeBinarySID(16, 0x3000)
	dacl := encodeBinaryACL(2, encodeBinaryACE(binACEAccessAllowed, ACEFlagInherited, FileAllAccess, baSID, nil))
	sacl := encodeBinaryACL(2, encodeBinaryACE(binACESystemMandatoryLabel, 0, MandatoryNoWriteUp, hiSID, nil))

	f.Add([]byte{})
	f.Add(make([]byte, 20))
	f.Add(encodeBinarySD(seSelfRelative|seDACLPresent, sySID, nil, nil, nil))
	f.Add(encodeBinarySD(seSelfRelative|seDACLPresent|seSACLPresent, sySID, baSID, sacl, dacl))

	f.Fuzz(func(t *testing.T, raw []byte) {
		sd, err := ParseBinarySD(raw)
		if err != nil {
			return
		}
		_ = Evaluate(StandardUserToken(), sd, ObjectFile, FileReadData|FileWriteData)
		_ = NonAdminCanModifyService(sd)
	})
}
