package remediation

import (
	"strings"
	"testing"
)

func verifiedEndToEndResult() VerificationResult {
	return VerificationResult{
		ActionID:                "REM-E2E-1",
		Status:                  VerifyExactPostcondition,
		VerificationMode:        ModeExactPlannedPostcondition,
		ExactPostconditionMatch: true,
		Decision: VerificationDecision{
			ScopeComparable:                DimVerified,
			PolicyComparable:               DimVerified,
			SnapshotBindingVerified:        DimVerified,
			ResourceIdentityVerified:       DimVerified,
			BeforeStateVerified:            DimVerified,
			ExactPostconditionVerified:     DimVerified,
			ExecutionCorrelated:            DimVerified,
			SignatureTrusted:               DimVerified,
			LifecycleVerified:              DimVerified,
			RecoveryBindingVerified:        DimVerified,
			ChronologyVerified:             DimVerified,
			CurrentStateEstablished:        DimVerified,
			SecurityAssessmentPassed:       DimVerified,
			SnapshotSignatureTrusted:       DimVerified,
			BeforeSnapshotSignatureTrusted: DimVerified,
			AfterSnapshotSignatureTrusted:  DimVerified,
		},
	}
}

func TestEndToEndAuthenticatedVerificationDimensions(t *testing.T) {
	reqE2E := VerificationRequirements{
		RequireExactPostcondition:    true,
		RequireJournalCorrelation:    true,
		RequireAuthenticated:         true,
		RequireEndToEndAuthenticated: true,
		MinAssurance:                 "end_to_end_authenticated",
	}

	t.Run("full_end_to_end_authenticated_succeeds", func(t *testing.T) {
		got := finalizeVerification(verifiedEndToEndResult(), reqE2E)
		if got.Status != VerifyAuthenticated {
			t.Fatalf("status=%s detail=%s", got.Status, got.Detail)
		}
		if got.Decision.EndToEndAuthenticated != DimVerified {
			t.Fatalf("EndToEndAuthenticated=%s, want verified", got.Decision.EndToEndAuthenticated)
		}
		if got.Decision.VerificationScopeClass != ScopeClassEndToEndAuthenticated {
			t.Fatalf("ScopeClass=%s, want %s", got.Decision.VerificationScopeClass, ScopeClassEndToEndAuthenticated)
		}
	})

	cases := []struct {
		name      string
		mutate    func(*VerificationResult)
		wantClass string
		wantE2E   string
		wantSub   string
	}{
		{
			name: "missing_before_snapshot_signature",
			mutate: func(r *VerificationResult) {
				r.Decision.BeforeSnapshotSignatureTrusted = DimUnauthenticated
				r.Decision.SnapshotSignatureTrusted = DimLimited
			},
			wantClass: ScopeClassJournalAuthenticatedOnly,
			wantE2E:   DimLimited,
			wantSub:   "before-snapshot",
		},
		{
			name: "missing_after_snapshot_signature",
			mutate: func(r *VerificationResult) {
				r.Decision.AfterSnapshotSignatureTrusted = DimUnauthenticated
				r.Decision.SnapshotSignatureTrusted = DimLimited
			},
			wantClass: ScopeClassJournalAuthenticatedOnly,
			wantE2E:   DimLimited,
			wantSub:   "after-snapshot",
		},
		{
			name: "both_snapshots_unsigned",
			mutate: func(r *VerificationResult) {
				r.Decision.BeforeSnapshotSignatureTrusted = DimUnauthenticated
				r.Decision.AfterSnapshotSignatureTrusted = DimUnauthenticated
				r.Decision.SnapshotSignatureTrusted = DimUnauthenticated
			},
			wantClass: ScopeClassJournalAuthenticatedOnly,
			wantE2E:   DimLimited,
			wantSub:   "before-snapshot",
		},
		{
			name: "failed_snapshot_signature",
			mutate: func(r *VerificationResult) {
				r.Decision.AfterSnapshotSignatureTrusted = DimFailed
				r.Decision.SnapshotSignatureTrusted = DimFailed
			},
			wantClass: ScopeClassUnverified,
			wantE2E:   DimFailed,
			wantSub:   "after-snapshot",
		},
		{
			name: "untrusted_journal_signature",
			mutate: func(r *VerificationResult) {
				r.Decision.SignatureTrusted = DimFailed
			},
			wantClass: ScopeClassUnverified,
			wantE2E:   DimFailed,
			wantSub:   "execution journal signature",
		},
		{
			name: "post_reboot_reassessment_rejected",
			mutate: func(r *VerificationResult) {
				r.VerificationMode = ModePostRebootReassessment
				r.Decision.CurrentStateEstablished = DimLimited
				r.Limitations = append(r.Limitations, "post_reboot: device/inode equality after reboot does not prove continuity")
			},
			wantClass: ScopeClassPostRebootReassessment,
			wantE2E:   DimLimited,
			wantSub:   "post-reboot",
		},
		{
			name: "incomplete_current_state_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.CurrentStateEstablished = DimUnknown
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "current resource state",
		},
		{
			name: "failed_exact_postcondition_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.ExactPostconditionVerified = DimFailed
				r.ExactPostconditionMatch = false
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "exact planned postcondition",
		},
		{
			name: "failed_security_assessment_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.SecurityAssessmentPassed = DimFailed
			},
			wantClass: ScopeClassUnverified,
			wantE2E:   DimFailed,
			wantSub:   "security assessment",
		},
		{
			name: "failed_lifecycle_history_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.LifecycleVerified = DimFailed
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "lifecycle history",
		},
		{
			name: "failed_recovery_binding_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.RecoveryBindingVerified = DimFailed
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "recovery artifact binding",
		},
		{
			name: "failed_chronology_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.ChronologyVerified = DimFailed
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "chronology",
		},
		{
			name: "failed_scope_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.ScopeComparable = DimFailed
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "execution scope",
		},
		{
			name: "failed_resource_identity_rejected",
			mutate: func(r *VerificationResult) {
				r.Decision.ResourceIdentityVerified = DimFailed
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "resource identity",
		},
		{
			name: "contradictory_prior_failure_rejected",
			mutate: func(r *VerificationResult) {
				r.Status = VerifyStillFailing
			},
			wantClass: ScopeClassHistoricalAuthenticated,
			wantE2E:   DimLimited,
			wantSub:   "end-to-end",
		},
		{
			name: "snapshot_signature_summary_only_limited",
			mutate: func(r *VerificationResult) {
				r.Decision.SnapshotSignatureTrusted = DimLimited
			},
			wantClass: ScopeClassJournalAuthenticatedOnly,
			wantE2E:   DimLimited,
			wantSub:   "both before and after snapshots",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := verifiedEndToEndResult()
			tc.mutate(&in)
			got := finalizeVerification(in, reqE2E)
			if got.Status == VerifyAuthenticated {
				t.Fatalf("case %s unexpectedly succeeded with VerifyAuthenticated: %+v", tc.name, got)
			}
			if got.Decision.EndToEndAuthenticated != tc.wantE2E {
				t.Fatalf("case %s EndToEndAuthenticated=%s want %s", tc.name, got.Decision.EndToEndAuthenticated, tc.wantE2E)
			}
			if got.Decision.VerificationScopeClass != tc.wantClass {
				t.Fatalf("case %s VerificationScopeClass=%s want %s", tc.name, got.Decision.VerificationScopeClass, tc.wantClass)
			}
			if !strings.Contains(strings.ToLower(got.Detail), strings.ToLower(tc.wantSub)) {
				t.Fatalf("case %s detail %q missing expected substring %q", tc.name, got.Detail, tc.wantSub)
			}
		})
	}
}

func TestVerificationScopeClassDistinctions(t *testing.T) {
	t.Run("journal_authenticated_only_backward_compatible", func(t *testing.T) {
		in := verifiedEndToEndResult()
		in.Decision.BeforeSnapshotSignatureTrusted = DimUnauthenticated
		in.Decision.AfterSnapshotSignatureTrusted = DimUnauthenticated
		in.Decision.SnapshotSignatureTrusted = DimUnauthenticated
		got := finalizeVerification(in, VerificationRequirements{
			RequireExactPostcondition: true,
			RequireJournalCorrelation: true,
			RequireAuthenticated:      true,
			MinAssurance:              "authenticated",
		})
		if got.Status != VerifyAuthenticated {
			t.Fatalf("backward-compatible journal-authenticated mode failed: %s (%s)", got.Status, got.Detail)
		}
		if got.Decision.EndToEndAuthenticated != DimLimited {
			t.Fatalf("expected EndToEndAuthenticated=limited without signed snapshots, got %s", got.Decision.EndToEndAuthenticated)
		}
		if got.Decision.VerificationScopeClass != ScopeClassJournalAuthenticatedOnly {
			t.Fatalf("expected ScopeClassJournalAuthenticatedOnly, got %s", got.Decision.VerificationScopeClass)
		}
	})

	t.Run("current_state_unauthenticated", func(t *testing.T) {
		in := verifiedEndToEndResult()
		in.Decision.SignatureTrusted = DimNotApplicable
		in.Decision.ExecutionCorrelated = DimNotApplicable
		in.Decision.BeforeSnapshotSignatureTrusted = DimNotApplicable
		in.Decision.AfterSnapshotSignatureTrusted = DimNotApplicable
		in.Decision.SnapshotSignatureTrusted = DimNotApplicable
		got := finalizeVerification(in, VerificationRequirements{RequireExactPostcondition: true})
		if got.Decision.VerificationScopeClass != ScopeClassCurrentStateUnauth {
			t.Fatalf("expected %s, got %s", ScopeClassCurrentStateUnauth, got.Decision.VerificationScopeClass)
		}
	})

	t.Run("aggregate_control_only", func(t *testing.T) {
		in := VerificationResult{
			ActionID:         "AGG-1",
			Status:           VerifyFixed,
			VerificationMode: ModeHistoricalControlComparison,
			Decision:         emptyDecision(),
		}
		got := finalizeVerification(in, VerificationRequirements{})
		if got.Decision.VerificationScopeClass != ScopeClassAggregateControlOnly {
			t.Fatalf("expected %s, got %s", ScopeClassAggregateControlOnly, got.Decision.VerificationScopeClass)
		}
	})

	t.Run("validate_verify_options_end_to_end", func(t *testing.T) {
		if err := validateVerifyOptions(VerifyOptions{RequireEndToEndAuthenticated: true}); err == nil {
			t.Fatal("expected error without --journal")
		}
		if err := validateVerifyOptions(VerifyOptions{MinAssurance: "end_to_end_authenticated", JournalPath: "/tmp/j.json"}); err == nil {
			t.Fatal("expected error without trust material")
		}
		if err := validateVerifyOptions(VerifyOptions{MinAssurance: "end_to_end_authenticated", JournalPath: "/tmp/j.json", TrustedKeyPath: "/tmp/k.json"}); err != nil {
			t.Fatalf("unexpected error for valid e2e options: %v", err)
		}
	})
}
