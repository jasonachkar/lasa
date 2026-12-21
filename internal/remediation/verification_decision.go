package remediation

import (
	"fmt"
	"strings"
)

// Tri-state evidence classifications for independent verification dimensions.
const (
	DimUnknown         = "unknown"
	DimNotApplicable   = "not_applicable"
	DimVerified        = "verified"
	DimFailed          = "failed"
	DimLimited         = "limited"
	DimUnauthenticated = "unauthenticated"
)

// Explicit verification scope classifications distinguishing authenticated
// journal provenance, authenticated snapshots, end-to-end authentication,
// historical evidence, current-state verification, post-reboot reassessment,
// and aggregate control compliance.
const (
	ScopeClassEndToEndAuthenticated    = "end_to_end_authenticated"
	ScopeClassJournalAuthenticatedOnly = "journal_authenticated_only"
	ScopeClassHistoricalAuthenticated  = "historical_authenticated_evidence"
	ScopeClassPostRebootReassessment   = "post_reboot_reassessment"
	ScopeClassCurrentStateUnauth       = "current_state_unauthenticated"
	ScopeClassAggregateControlOnly     = "aggregate_control_compliance"
	ScopeClassUnverified               = "unverified"
)

// VerificationDecision holds independent typed verification dimensions.
// Cryptographic authentication never erases failures from other dimensions.
type VerificationDecision struct {
	ScopeComparable            string `json:"scope_comparable"`
	PolicyComparable           string `json:"policy_comparable"`
	SnapshotBindingVerified    string `json:"snapshot_binding_verified"`
	ResourceIdentityVerified   string `json:"resource_identity_verified"`
	BeforeStateVerified        string `json:"before_state_verified"`
	ExactPostconditionVerified string `json:"exact_postcondition_verified"`
	ExecutionCorrelated        string `json:"execution_correlated"`
	SignatureTrusted           string `json:"signature_trusted"`
	LifecycleVerified          string `json:"lifecycle_verified"`
	RecoveryBindingVerified    string `json:"recovery_binding_verified"`
	ChronologyVerified         string `json:"chronology_verified"`
	CurrentStateEstablished    string `json:"current_state_established"`
	SecurityAssessmentPassed   string `json:"security_assessment_passed"`
	// SnapshotSignatureTrusted is independent of journal SignatureTrusted.
	// It is DimVerified only when BOTH before and after snapshot manifests
	// are cryptographically verified against the configured trust store.
	SnapshotSignatureTrusted       string `json:"snapshot_signature_trusted"`
	BeforeSnapshotSignatureTrusted string `json:"before_snapshot_signature_trusted,omitempty"`
	AfterSnapshotSignatureTrusted  string `json:"after_snapshot_signature_trusted,omitempty"`
	// EndToEndAuthenticated is DimVerified only when journal provenance,
	// BOTH before and after snapshot manifests, same-boot scope, chronology,
	// recovery binding, exact postcondition, current state, and security
	// assessment are all independently verified without disqualifying limitations.
	EndToEndAuthenticated  string `json:"end_to_end_authenticated,omitempty"`
	VerificationScopeClass string `json:"verification_scope_class,omitempty"`
}

// VerificationRequirements describes what the selected workflow must establish.
type VerificationRequirements struct {
	RequireExactPostcondition    bool
	RequireJournalCorrelation    bool
	RequireAuthenticated         bool
	RequireEndToEndAuthenticated bool
	AllowLegacyLimited           bool
	AllowPostReboot              bool
	MinAssurance                 string
}

func emptyDecision() VerificationDecision {
	return VerificationDecision{
		ScopeComparable:                DimUnknown,
		PolicyComparable:               DimUnknown,
		SnapshotBindingVerified:        DimUnknown,
		ResourceIdentityVerified:       DimUnknown,
		BeforeStateVerified:            DimUnknown,
		ExactPostconditionVerified:     DimUnknown,
		ExecutionCorrelated:            DimNotApplicable,
		SignatureTrusted:               DimNotApplicable,
		LifecycleVerified:              DimNotApplicable,
		RecoveryBindingVerified:        DimNotApplicable,
		ChronologyVerified:             DimUnknown,
		CurrentStateEstablished:        DimUnknown,
		SecurityAssessmentPassed:       DimUnknown,
		SnapshotSignatureTrusted:       DimNotApplicable,
		BeforeSnapshotSignatureTrusted: DimNotApplicable,
		AfterSnapshotSignatureTrusted:  DimNotApplicable,
		EndToEndAuthenticated:          DimNotApplicable,
		VerificationScopeClass:         ScopeClassUnverified,
	}
}

func dimOK(v string) bool {
	return v == DimVerified || v == DimNotApplicable
}

// finalizeVerification computes the overall Status/Mode/Provenance from independent
// dimensions without erasing earlier security failures.
func finalizeVerification(res VerificationResult, req VerificationRequirements) VerificationResult {
	if res.Decision.ScopeComparable == "" {
		res.Decision = emptyDecision()
	}
	d := res.Decision

	// Preserve explicit failure statuses already established by earlier stages.
	priorFailure := isDisqualifyingStatus(res.Status)

	authOK := d.SignatureTrusted == DimVerified
	exactOK := d.ExactPostconditionVerified == DimVerified
	corrOK := d.ExecutionCorrelated == DimVerified
	// Mandatory authenticated dimensions require positive DimVerified — DimNotApplicable
	// cannot satisfy recovery, lifecycle, scope, or identity requirements.
	scopeOK := d.ScopeComparable == DimVerified
	policyOK := dimOK(d.PolicyComparable)
	bindOK := dimOK(d.SnapshotBindingVerified)
	identOK := d.ResourceIdentityVerified == DimVerified
	beforeOK := dimOK(d.BeforeStateVerified)
	chronoOK := d.ChronologyVerified == DimVerified
	lifeOK := d.LifecycleVerified == DimVerified
	recovOK := d.RecoveryBindingVerified == DimVerified
	secOK := dimOK(d.SecurityAssessmentPassed)
	currentStateOK := d.CurrentStateEstablished == DimVerified
	postRebootLimited := hasPostRebootLimitation(res.Limitations) || res.VerificationMode == ModePostRebootReassessment
	bothSnapshotsTrusted := d.SnapshotSignatureTrusted == DimVerified &&
		d.BeforeSnapshotSignatureTrusted == DimVerified &&
		d.AfterSnapshotSignatureTrusted == DimVerified

	// Authenticated provenance updates provenance only; it never forces success.
	if authOK {
		res.ExecutionProvenance = ProvenanceAuthenticated
		res.Limitations = appendUnique(res.Limitations, "trust_boundary: authenticated local evidence proves signer identity within the configured trust store; it does not prove the host kernel was uncompromised")
	}

	authenticatedSuccess := scopeOK && policyOK && bindOK && identOK && beforeOK && exactOK &&
		corrOK && authOK && lifeOK && recovOK && chronoOK && secOK && !priorFailure &&
		!hasDisqualifyingLimitation(res.Limitations)

	// End-to-end authenticated verification additionally requires BOTH before
	// and after snapshot signatures, positively established current state,
	// non-failed security assessment, and no post-reboot continuity break.
	endToEndSuccess := authenticatedSuccess && bothSnapshotsTrusted && currentStateOK &&
		d.SecurityAssessmentPassed == DimVerified && !postRebootLimited

	switch {
	case endToEndSuccess:
		res.Decision.EndToEndAuthenticated = DimVerified
		res.Decision.VerificationScopeClass = ScopeClassEndToEndAuthenticated
	case d.SignatureTrusted == DimFailed || d.SnapshotSignatureTrusted == DimFailed ||
		d.BeforeSnapshotSignatureTrusted == DimFailed || d.AfterSnapshotSignatureTrusted == DimFailed:
		res.Decision.EndToEndAuthenticated = DimFailed
		if postRebootLimited {
			res.Decision.VerificationScopeClass = ScopeClassPostRebootReassessment
		} else {
			res.Decision.VerificationScopeClass = ScopeClassUnverified
		}
	case postRebootLimited:
		res.Decision.EndToEndAuthenticated = DimLimited
		res.Decision.VerificationScopeClass = ScopeClassPostRebootReassessment
	case authenticatedSuccess && !bothSnapshotsTrusted:
		res.Decision.EndToEndAuthenticated = DimLimited
		res.Decision.VerificationScopeClass = ScopeClassJournalAuthenticatedOnly
	case authOK && (priorFailure || !currentStateOK || !exactOK || !scopeOK || !identOK || !lifeOK || !recovOK || !chronoOK):
		res.Decision.EndToEndAuthenticated = DimLimited
		res.Decision.VerificationScopeClass = ScopeClassHistoricalAuthenticated
	case req.RequireEndToEndAuthenticated:
		res.Decision.EndToEndAuthenticated = DimFailed
		res.Decision.VerificationScopeClass = ScopeClassUnverified
	case exactOK && currentStateOK && !priorFailure:
		res.Decision.EndToEndAuthenticated = DimUnauthenticated
		res.Decision.VerificationScopeClass = ScopeClassCurrentStateUnauth
	case res.VerificationMode == ModeHistoricalControlComparison || res.VerificationMode == ModeResourcePostureComparison:
		res.Decision.EndToEndAuthenticated = DimNotApplicable
		res.Decision.VerificationScopeClass = ScopeClassAggregateControlOnly
	default:
		if authOK || bothSnapshotsTrusted {
			res.Decision.EndToEndAuthenticated = DimLimited
		} else {
			res.Decision.EndToEndAuthenticated = DimUnauthenticated
		}
		res.Decision.VerificationScopeClass = ScopeClassUnverified
	}

	switch {
	case req.RequireEndToEndAuthenticated:
		if endToEndSuccess {
			res.VerificationMode = ModeAuthenticatedProvenance
			res.Status = VerifyAuthenticated
			if res.Detail == "" {
				res.Detail = "end-to-end authenticated exact planned postcondition established"
			}
		} else {
			res.Status = VerifyIncomparable
			res.Detail = prependDetail(endToEndFailureReason(res), res.Detail)
		}
	case req.RequireAuthenticated:
		if authenticatedSuccess {
			res.VerificationMode = ModeAuthenticatedProvenance
			res.Status = VerifyAuthenticated
			if res.Detail == "" {
				res.Detail = "authenticated exact planned postcondition established"
			}
		} else if authOK && priorFailure {
			// Signed unsuccessful / limited operation: keep failure, note auth.
			res.VerificationMode = ModeAuthenticatedProvenance
			res.Detail = prependDetail("authenticated evidence of unsuccessful or limited verification", res.Detail)
		} else if !authOK {
			res.Status = VerifyIncomparable
			res.Detail = prependDetail("authenticated verification required but signature was not trusted", res.Detail)
		} else {
			res.Status = VerifyIncomparable
			res.Detail = prependDetail("authenticated verification requirements not satisfied", res.Detail)
		}
	case req.RequireJournalCorrelation && corrOK && exactOK && !priorFailure:
		if res.VerificationMode == "" || res.VerificationMode == ModeExactPlannedPostcondition || res.VerificationMode == ModePlannedOperation {
			res.VerificationMode = ModeJournalCorrelated
		}
		if res.ExecutionProvenance == "" || res.ExecutionProvenance == ProvenanceUnprovenSnapshot {
			res.ExecutionProvenance = ProvenanceLocalJournal
		}
	case exactOK && !priorFailure && res.Status != VerifyExactPostcondition && res.Status != VerifyAuthenticated:
		if res.Status == VerifyFixed || res.Status == VerifyPartiallyFixed || res.Status == "" {
			res.Status = VerifyExactPostcondition
		}
		if res.VerificationMode == ModePlannedOperation || res.VerificationMode == "" {
			res.VerificationMode = ModeExactPlannedPostcondition
		}
	}

	if err := enforceMinAssuranceStrict(res, req); err != nil {
		res.Status = VerifyIncomparable
		res.Detail = err.Error()
	}
	return res
}

func isDisqualifyingStatus(status string) bool {
	switch status {
	case VerifyStillFailing, VerifyUnknownLostVisibility, VerifyRegressed, VerifyNewIssueIntroduced,
		VerifyResourceReplaced, VerifyIncomparable, VerifyPostureImproved:
		return true
	default:
		return false
	}
}

func hasDisqualifyingLimitation(lims []string) bool {
	for _, l := range lims {
		if strings.Contains(l, "legacy_report_limitation") {
			return true
		}
	}
	return false
}

func hasPostRebootLimitation(lims []string) bool {
	for _, l := range lims {
		if strings.Contains(l, "post_reboot:") {
			return true
		}
	}
	return false
}

func endToEndFailureReason(res VerificationResult) string {
	d := res.Decision
	switch {
	case d.SignatureTrusted != DimVerified:
		return "end-to-end authenticated verification requires a trusted execution journal signature"
	case d.BeforeSnapshotSignatureTrusted != DimVerified:
		return "end-to-end authenticated verification requires a trusted before-snapshot evidence manifest signature"
	case d.AfterSnapshotSignatureTrusted != DimVerified:
		return "end-to-end authenticated verification requires a trusted after-snapshot evidence manifest signature"
	case d.SnapshotSignatureTrusted != DimVerified:
		return "end-to-end authenticated verification requires trusted signatures on both before and after snapshots"
	case hasPostRebootLimitation(res.Limitations) || res.VerificationMode == ModePostRebootReassessment:
		return "end-to-end authenticated verification cannot be satisfied across a post-reboot reassessment"
	case d.CurrentStateEstablished != DimVerified:
		return "end-to-end authenticated verification requires positively established current resource state"
	case d.ExactPostconditionVerified != DimVerified:
		return "end-to-end authenticated verification requires exact planned postcondition verification"
	case d.SecurityAssessmentPassed != DimVerified:
		return "end-to-end authenticated verification requires passing post-remediation security assessment"
	case d.LifecycleVerified != DimVerified:
		return "end-to-end authenticated verification requires verified lifecycle history"
	case d.RecoveryBindingVerified != DimVerified:
		return "end-to-end authenticated verification requires verified recovery artifact binding"
	case d.ChronologyVerified != DimVerified:
		return "end-to-end authenticated verification requires verified chronology"
	case d.ScopeComparable != DimVerified:
		return "end-to-end authenticated verification requires comparable execution scope"
	case d.ResourceIdentityVerified != DimVerified:
		return "end-to-end authenticated verification requires verified resource identity"
	default:
		return "end-to-end authenticated verification requirements not satisfied"
	}
}

func prependDetail(prefix, detail string) string {
	prefix = strings.TrimSpace(prefix)
	detail = strings.TrimSpace(detail)
	if prefix == "" {
		return detail
	}
	if detail == "" {
		return prefix
	}
	return prefix + "; " + detail
}

func appendUnique(list []string, msg string) []string {
	if msg == "" {
		return list
	}
	for _, e := range list {
		if e == msg {
			return list
		}
	}
	return append(list, msg)
}

func enforceMinAssuranceStrict(res VerificationResult, req VerificationRequirements) error {
	min := strings.TrimSpace(strings.ToLower(req.MinAssurance))
	if min == "" {
		return nil
	}
	switch min {
	case "planned_operation":
		if res.VerificationMode == ModeLegacyLimitedAssurance && !req.AllowLegacyLimited {
			return fmt.Errorf("min-assurance planned_operation not satisfied by legacy_limited_assurance_comparison")
		}
		if res.VerificationMode == ModePostRebootReassessment && !req.AllowPostReboot {
			return fmt.Errorf("min-assurance planned_operation not satisfied by post_reboot_reassessment alone")
		}
		if isDisqualifyingStatus(res.Status) && res.Status != VerifyPostureImproved {
			return fmt.Errorf("min-assurance planned_operation not satisfied: status=%s", res.Status)
		}
		return nil
	case "exact_postcondition", "exact_planned_postcondition":
		if res.Decision.ExactPostconditionVerified != DimVerified || !res.ExactPostconditionMatch {
			return fmt.Errorf("min-assurance exact_postcondition not established")
		}
		if isDisqualifyingStatus(res.Status) {
			return fmt.Errorf("min-assurance exact_postcondition not satisfied: status=%s", res.Status)
		}
		return nil
	case "journal_correlated":
		if res.Decision.ExecutionCorrelated != DimVerified {
			return fmt.Errorf("min-assurance journal_correlated not established")
		}
		if res.Decision.ExactPostconditionVerified != DimVerified || isDisqualifyingStatus(res.Status) {
			return fmt.Errorf("min-assurance journal_correlated not satisfied: postcondition/security failed")
		}
		return nil
	case "authenticated":
		if res.Decision.SignatureTrusted != DimVerified {
			return fmt.Errorf("min-assurance authenticated not established")
		}
		if res.Decision.LifecycleVerified != DimVerified {
			return fmt.Errorf("min-assurance authenticated requires verified lifecycle history")
		}
		if res.Decision.RecoveryBindingVerified != DimVerified {
			return fmt.Errorf("min-assurance authenticated requires verified recovery binding")
		}
		if res.Decision.ChronologyVerified != DimVerified {
			return fmt.Errorf("min-assurance authenticated requires verified chronology")
		}
		if res.Decision.ExecutionCorrelated != DimVerified {
			return fmt.Errorf("min-assurance authenticated requires journal correlation")
		}
		if res.Status != VerifyAuthenticated {
			return fmt.Errorf("min-assurance authenticated not satisfied: status=%s", res.Status)
		}
		return nil
	case "end_to_end_authenticated":
		if res.Decision.EndToEndAuthenticated != DimVerified {
			return fmt.Errorf("min-assurance end_to_end_authenticated not established: %s", endToEndFailureReason(res))
		}
		if res.Decision.BeforeSnapshotSignatureTrusted != DimVerified || res.Decision.AfterSnapshotSignatureTrusted != DimVerified || res.Decision.SnapshotSignatureTrusted != DimVerified {
			return fmt.Errorf("min-assurance end_to_end_authenticated requires trusted signatures on both before and after snapshots")
		}
		if res.Decision.CurrentStateEstablished != DimVerified {
			return fmt.Errorf("min-assurance end_to_end_authenticated requires established current resource state")
		}
		if hasPostRebootLimitation(res.Limitations) || res.VerificationMode == ModePostRebootReassessment {
			return fmt.Errorf("min-assurance end_to_end_authenticated cannot be satisfied by post_reboot_reassessment")
		}
		if res.Status != VerifyAuthenticated {
			return fmt.Errorf("min-assurance end_to_end_authenticated not satisfied: status=%s", res.Status)
		}
		return nil
	default:
		return fmt.Errorf("unsupported min-assurance value %q", min)
	}
}
