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
	// A signed journal never authenticates otherwise unsigned snapshot contents.
	SnapshotSignatureTrusted string `json:"snapshot_signature_trusted"`
}

// VerificationRequirements describes what the selected workflow must establish.
type VerificationRequirements struct {
	RequireExactPostcondition bool
	RequireJournalCorrelation bool
	RequireAuthenticated      bool
	AllowLegacyLimited        bool
	AllowPostReboot           bool
	MinAssurance              string
}

func emptyDecision() VerificationDecision {
	return VerificationDecision{
		ScopeComparable:            DimUnknown,
		PolicyComparable:           DimUnknown,
		SnapshotBindingVerified:    DimUnknown,
		ResourceIdentityVerified:   DimUnknown,
		BeforeStateVerified:        DimUnknown,
		ExactPostconditionVerified: DimUnknown,
		ExecutionCorrelated:        DimNotApplicable,
		SignatureTrusted:           DimNotApplicable,
		LifecycleVerified:          DimNotApplicable,
		RecoveryBindingVerified:    DimNotApplicable,
		ChronologyVerified:         DimUnknown,
		CurrentStateEstablished:    DimUnknown,
		SecurityAssessmentPassed:   DimUnknown,
		SnapshotSignatureTrusted:   DimNotApplicable,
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

	// Authenticated provenance updates provenance only; it never forces success.
	if authOK {
		res.ExecutionProvenance = ProvenanceAuthenticated
		res.Limitations = appendUnique(res.Limitations, "trust_boundary: authenticated local evidence proves signer identity within the configured trust store; it does not prove the host kernel was uncompromised")
	}

	authenticatedSuccess := scopeOK && policyOK && bindOK && identOK && beforeOK && exactOK &&
		corrOK && authOK && lifeOK && recovOK && chronoOK && secOK && !priorFailure &&
		!hasDisqualifyingLimitation(res.Limitations)

	switch {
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
	default:
		return fmt.Errorf("unsupported min-assurance value %q", min)
	}
}
