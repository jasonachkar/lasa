package remediation

import "testing"

func TestFinalizeVerificationRequiresEachAuthenticatedDimension(t *testing.T) {
	base := func() VerificationResult {
		return VerificationResult{
			Status:                  VerifyExactPostcondition,
			ExactPostconditionMatch: true,
			Decision: VerificationDecision{
				ScopeComparable:            DimVerified,
				PolicyComparable:           DimVerified,
				SnapshotBindingVerified:    DimVerified,
				ResourceIdentityVerified:   DimVerified,
				BeforeStateVerified:        DimVerified,
				ExactPostconditionVerified: DimVerified,
				ExecutionCorrelated:        DimVerified,
				SignatureTrusted:           DimVerified,
				LifecycleVerified:          DimVerified,
				RecoveryBindingVerified:    DimVerified,
				ChronologyVerified:         DimVerified,
				CurrentStateEstablished:    DimVerified,
				SecurityAssessmentPassed:   DimVerified,
			},
		}
	}
	req := VerificationRequirements{RequireAuthenticated: true, MinAssurance: "authenticated"}

	ok := finalizeVerification(base(), req)
	if ok.Status != VerifyAuthenticated {
		t.Fatalf("expected authenticated success, got %s (%s)", ok.Status, ok.Detail)
	}

	cases := []struct {
		name string
		mut  func(*VerificationDecision)
	}{
		{"scope", func(d *VerificationDecision) { d.ScopeComparable = DimNotApplicable }},
		{"identity", func(d *VerificationDecision) { d.ResourceIdentityVerified = DimNotApplicable }},
		{"lifecycle", func(d *VerificationDecision) { d.LifecycleVerified = DimNotApplicable }},
		{"recovery", func(d *VerificationDecision) { d.RecoveryBindingVerified = DimNotApplicable }},
		{"chronology", func(d *VerificationDecision) { d.ChronologyVerified = DimUnknown }},
		{"signature", func(d *VerificationDecision) { d.SignatureTrusted = DimUnauthenticated }},
		{"correlation", func(d *VerificationDecision) { d.ExecutionCorrelated = DimFailed }},
		{"postcondition", func(d *VerificationDecision) { d.ExactPostconditionVerified = DimFailed }},
	}
	for _, tc := range cases {
		res := base()
		tc.mut(&res.Decision)
		got := finalizeVerification(res, req)
		if got.Status == VerifyAuthenticated {
			t.Fatalf("case %s: DimNotApplicable/failure must prevent authenticated success, got %+v", tc.name, got)
		}
	}
}

func TestEnforceMinAssuranceAuthenticatedRejectsHistoricalOnly(t *testing.T) {
	res := VerificationResult{
		Status: VerifyExactPostcondition,
		Decision: VerificationDecision{
			SignatureTrusted:        DimVerified,
			LifecycleVerified:       DimVerified,
			RecoveryBindingVerified: DimVerified,
			ChronologyVerified:      DimVerified,
			ExecutionCorrelated:     DimVerified,
		},
	}
	err := enforceMinAssuranceStrict(res, VerificationRequirements{MinAssurance: "authenticated"})
	if err == nil {
		t.Fatal("historical exact posture must not satisfy authenticated min-assurance")
	}
}
