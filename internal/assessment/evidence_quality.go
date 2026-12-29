package assessment

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func parseStrictBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on", "enabled":
		return true, true
	case "0", "false", "no", "off", "disabled":
		return false, true
	default:
		return false, false
	}
}

func parseStrictInt(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseStrictNonNegInt(raw string) (int, bool) {
	n, ok := parseStrictInt(raw)
	if !ok || n < 0 {
		return 0, false
	}
	return n, true
}

func obsErrorReasonCode(errorCode string) (domain.ReasonCode, bool) {
	switch strings.ToUpper(strings.TrimSpace(errorCode)) {
	case "EACCES", "EPERM", "PERMISSION_DENIED":
		return domain.ReasonPermissionDenied, true
	case "API_UNAVAILABLE":
		return domain.ReasonAPIUnavailable, true
	case "PRIVACY_BLOCKED":
		return domain.ReasonProtectedResource, true
	default:
		return "", false
	}
}

// hostScopeMismatch checks whether an observation belongs to a different resource
// or host than snap.Host. Unscoped observations (empty Subject/ResourceID) remain
// allowed for backward compatibility with minimal test fixtures.
func hostScopeMismatch(o domain.Observation, host domain.Host) bool {
	if host.ID != "" {
		if o.Subject != "" && o.Subject != host.ID {
			return true
		}
		if o.ResourceID != "" && o.ResourceID != host.ID {
			return true
		}
	}
	return false
}

// validateObservation checks observation quality, conflict status, platform scope,
// error codes, integrity, completeness, and freshness WITHOUT mutating o.
// Returns (outcome, false) when the observation cannot support PASS/FAIL/NA,
// or (zero, true) when o is usable Observed evidence.
func validateObservation(ctx *EvalContext, key string, o domain.Observation) (evalOutcome, bool) {
	evIDs := obsEvidenceIDs(ctx, key, o)

	if ctx != nil && ctx.Conflicts != nil {
		if cids, conflicted := ctx.Conflicts[key]; conflicted && len(cids) > 0 {
			return evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "conflicting evidence",
				Reason:     fmt.Sprintf("conflicting observations for %s (%d distinct values)", key, len(cids)),
				ReasonCode: domain.ReasonConflictingEvidence,
				Confidence: "low",
				Evidence:   cids,
			}, false
		}
	}

	var host domain.Host
	if ctx != nil && ctx.Snapshot != nil {
		host = ctx.Snapshot.Host
	}
	if o.OSScope != "" && host.OS != "" && !strings.EqualFold(strings.TrimSpace(o.OSScope), strings.TrimSpace(host.OS)) {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "wrong platform",
			Reason:     fmt.Sprintf("observation %s is scoped to %s, not host OS %s", key, o.OSScope, host.OS),
			ReasonCode: domain.ReasonUnsupportedPlatform,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if hostScopeMismatch(o, host) {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "unrelated resource",
			Reason:     fmt.Sprintf("required observation %q does not belong to host %s", key, host.ID),
			ReasonCode: domain.ReasonMissingEvidence,
			Confidence: "low",
		}, false
	}

	if rc, ok := obsErrorReasonCode(o.ErrorCode); ok {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     strings.ToLower(strings.ReplaceAll(string(rc), "_", " ")),
			Reason:     fmt.Sprintf("observation %s unavailable (%s via %s)", key, rc, o.Source),
			ReasonCode: rc,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if o.State == domain.NotApplicable {
		return evalOutcome{
			Status:     domain.ControlNotApplicable,
			Actual:     strings.TrimSpace(o.Value),
			Reason:     fmt.Sprintf("%s is not supported or applicable on this host", key),
			ReasonCode: domain.ReasonNotApplicable,
			Confidence: "high",
			Evidence:   evIDs,
		}, false
	}

	if o.ReasonCode != "" && o.ReasonCode != domain.ReasonOK {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     strings.ToLower(strings.ReplaceAll(string(o.ReasonCode), "_", " ")),
			Reason:     fmt.Sprintf("observation %s incomplete (%s)", key, o.ReasonCode),
			ReasonCode: o.ReasonCode,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if strings.EqualFold(strings.TrimSpace(o.Integrity), "mismatch") || strings.EqualFold(strings.TrimSpace(o.Integrity), "failed") || strings.EqualFold(strings.TrimSpace(o.Integrity), "corrupt") {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "integrity mismatch",
			Reason:     fmt.Sprintf("observation %s failed integrity verification (%s)", key, o.Integrity),
			ReasonCode: domain.ReasonIntegrityFailure,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if strings.EqualFold(strings.TrimSpace(o.Completeness), "partial") || strings.EqualFold(strings.TrimSpace(o.Completeness), "incomplete") {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "incomplete",
			Reason:     fmt.Sprintf("observation %s completeness is %s", key, o.Completeness),
			ReasonCode: domain.ReasonIncomplete,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if strings.EqualFold(strings.TrimSpace(o.Freshness), "stale") {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "stale",
			Reason:     fmt.Sprintf("observation %s is marked stale", key),
			ReasonCode: domain.ReasonStaleEvidence,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if ctx != nil && !ctx.EvalTime.IsZero() {
		if !o.At.IsZero() && o.At.After(ctx.EvalTime) {
			return evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "future timestamp",
				Reason:     fmt.Sprintf("observation %s has future timestamp %s (eval time %s)", key, o.At.UTC().Format(time.RFC3339), ctx.EvalTime.UTC().Format(time.RFC3339)),
				ReasonCode: domain.ReasonStaleEvidence,
				Confidence: "low",
				Evidence:   evIDs,
			}, false
		}
		if ctx.MaxFreshnessHours > 0 {
			if o.At.IsZero() {
				return evalOutcome{
					Status:     domain.ControlUnknown,
					Actual:     "missing timestamp",
					Reason:     fmt.Sprintf("observation %s lacks collection timestamp required by max_freshness_hours=%d", key, ctx.MaxFreshnessHours),
					ReasonCode: domain.ReasonStaleEvidence,
					Confidence: "low",
					Evidence:   evIDs,
				}, false
			}
			if ctx.EvalTime.Sub(o.At) > time.Duration(ctx.MaxFreshnessHours)*time.Hour {
				return evalOutcome{
					Status:     domain.ControlUnknown,
					Actual:     "stale",
					Reason:     fmt.Sprintf("observation %s is stale (age exceeds %dh policy limit)", key, ctx.MaxFreshnessHours),
					ReasonCode: domain.ReasonStaleEvidence,
					Confidence: "low",
					Evidence:   evIDs,
				}, false
			}
		}
	}

	if strings.EqualFold(strings.TrimSpace(o.ErrorCode), "ERROR") {
		return evalOutcome{
			Status:     domain.ControlError,
			Actual:     "error",
			Reason:     fmt.Sprintf("error collecting %s from %s", key, o.Source),
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if o.State != domain.Observed {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     string(o.State),
			Reason:     fmt.Sprintf("observation %s state is %s", key, o.State),
			ReasonCode: domain.ReasonMissingEvidence,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	if strings.TrimSpace(o.Value) == "" {
		return evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "empty",
			Reason:     fmt.Sprintf("observation %s value is empty", key),
			ReasonCode: domain.ReasonParseError,
			Confidence: "low",
			Evidence:   evIDs,
		}, false
	}

	return evalOutcome{}, true
}

func obsEvidenceIDs(ctx *EvalContext, key string, o domain.Observation) []string {
	if ctx != nil && ctx.Conflicts != nil {
		if cids, ok := ctx.Conflicts[key]; ok && len(cids) > 0 {
			out := make([]string, len(cids))
			copy(out, cids)
			return out
		}
	}
	if o.ID != "" {
		return []string{o.ID}
	}
	return nil
}

// checkBoolPresence enforces positive-absence semantics for applicability gates:
// only a valid, Observed boolean "false" proves NOT_APPLICABLE (attaching its
// observation ID to ctx.appEvidence). Missing, malformed, or Unknown presence
// evidence sets ctx.appUnknown so Evaluate surfaces UNKNOWN instead of hiding
// missing visibility behind NOT_APPLICABLE.
func checkBoolPresence(ctx *EvalContext, key, absentReason string) (bool, string) {
	o, ok := ctx.read(key)
	if !ok {
		if cids, conflicted := ctx.Conflicts[key]; conflicted && len(cids) > 0 {
			ctx.appUnknown = &evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "conflicting evidence",
				Reason:     fmt.Sprintf("conflicting presence evidence for %s", key),
				ReasonCode: domain.ReasonConflictingEvidence,
				Confidence: "low",
				Evidence:   append([]string(nil), cids...),
			}
			return true, ""
		}
		ctx.appUnknown = &evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     "not collected",
			Reason:     fmt.Sprintf("required applicability observation %q was not collected", key),
			ReasonCode: domain.ReasonMissingEvidence,
			Confidence: "low",
		}
		return true, ""
	}
	out, valid := validateObservation(ctx, key, o)
	if !valid {
		if out.Status == domain.ControlNotApplicable {
			ctx.appEvidence = out.Evidence
			return false, absentReason
		}
		ctx.appUnknown = &out
		return true, ""
	}
	b, ok := parseStrictBool(o.Value)
	if !ok {
		ctx.appUnknown = &evalOutcome{
			Status:     domain.ControlUnknown,
			Actual:     strings.TrimSpace(o.Value),
			Reason:     fmt.Sprintf("malformed boolean applicability observation %s=%q", key, strings.TrimSpace(o.Value)),
			ReasonCode: domain.ReasonParseError,
			Confidence: "low",
			Evidence:   obsEvidenceIDs(ctx, key, o),
		}
		return true, ""
	}
	if !b {
		ctx.appEvidence = obsEvidenceIDs(ctx, key, o)
		return false, absentReason
	}
	return true, ""
}

func checkObsNotEqual(ctx *EvalContext, key, want, absentReason string) (bool, string) {
	o, ok := ctx.read(key)
	if !ok {
		return true, ""
	}
	out, valid := validateObservation(ctx, key, o)
	if !valid {
		if out.Status == domain.ControlNotApplicable {
			ctx.appEvidence = out.Evidence
			return false, absentReason
		}
		ctx.appUnknown = &out
		return true, ""
	}
	if !strings.EqualFold(strings.TrimSpace(o.Value), want) {
		ctx.appEvidence = obsEvidenceIDs(ctx, key, o)
		return false, absentReason
	}
	return true, ""
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
