package winacl

import "testing"

// BenchmarkEvaluateFileACL measures Evaluate's per-call cost against a
// realistic multi-ACE DACL -- the authorization engine's single hottest
// path, called once per modifyMasksForObject mask (up to 5 times) per
// resource by NonAdminCanModify, which the writable-resource enumeration
// loop calls once per real service/PATH-dir/scheduled-task on every scan.
func BenchmarkEvaluateFileACL(b *testing.B) {
	sd := SecurityDescriptor{
		OwnerSID:    LocalSystemSID,
		GroupSID:    AdministratorsSID,
		DACLPresent: true,
		DACL: []ACE{
			{Type: ACEDeny, Mask: FileWriteData, SID: WorldSID},
			{Type: ACEAllow, Mask: FileAllAccess, SID: AdministratorsSID},
			{Type: ACEAllow, Mask: FileGenericRead, SID: UsersSID},
			{Type: ACEAllow, Mask: FileAllAccess, SID: LocalSystemSID},
		},
	}
	tok := StandardUserToken()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec := Evaluate(tok, sd, ObjectFile, FileWriteData)
		if dec.Outcome != Deny {
			b.Fatalf("unexpected outcome %s", dec.Outcome)
		}
	}
}

// BenchmarkNonAdminCanModifyService measures the per-service cost
// WritableResourceCollector pays once for every real service on the host
// (SCM-reported systems commonly register 150-300+ services).
func BenchmarkNonAdminCanModifyService(b *testing.B) {
	sd := SecurityDescriptor{
		OwnerSID:    LocalSystemSID,
		GroupSID:    AdministratorsSID,
		DACLPresent: true,
		DACL: []ACE{
			{Type: ACEAllow, Mask: ServiceAllAccess, SID: LocalSystemSID},
			{Type: ACEAllow, Mask: ServiceAllAccess, SID: AdministratorsSID},
			{Type: ACEAllow, Mask: ServiceQueryStatus | ServiceQueryConfig | ServiceInterrogate | ServiceEnumerateDependents | ServiceUserDefinedControl, SID: UsersSID},
		},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec := NonAdminCanModifyService(sd)
		if dec.Outcome != Deny {
			b.Fatalf("unexpected outcome %s", dec.Outcome)
		}
	}
}

// BenchmarkParseBinarySD measures binary SECURITY_DESCRIPTOR parsing cost,
// paid once per GetFileSD/GetKeySD/service RawSD this session's new
// evalPathNonAdminModify/evalKeyNonAdminModify call.
func BenchmarkParseBinarySD(b *testing.B) {
	sySID := encodeBinarySID(5, 18)
	baSID := encodeBinarySID(5, 32, 544)
	dacl := encodeBinaryACL(2,
		encodeBinaryACE(binACEAccessDenied, 0, FileWriteData, encodeBinarySID(1, 0), nil),
		encodeBinaryACE(binACEAccessAllowed, 0, FileAllAccess, baSID, nil),
	)
	raw := encodeBinarySD(seSelfRelative|seDACLPresent, sySID, baSID, nil, dacl)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseBinarySD(raw); err != nil {
			b.Fatalf("ParseBinarySD: %v", err)
		}
	}
}
