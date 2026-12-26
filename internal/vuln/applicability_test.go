package vuln

import (
	"testing"
	"time"
)

func TestAssessApplicabilityAndRPI(t *testing.T) {
	now := time.Now().UTC()

	// Backport/superseded -> confirmed_not_affected and score 0.
	notAff := AssessApplicabilityAndRPI(ApplicabilityInput{
		VersionMatched: true,
		BackportFixed:  true,
		Severity:       "critical",
		Intel:          IntelMetadata{CISAKEV: true, EPSSScore: 0.95, IntelUpdatedAt: now},
		EvaluatedAt:    now,
	})
	if notAff.Applicability != ApplicabilityConfirmedNotAffected || notAff.Score != 0 {
		t.Fatalf("backported advisory must be confirmed_not_affected score=0, got %+v", notAff)
	}

	// Confirmed affected + KEV + high EPSS + exposed -> high priority, never compromise probability.
	kev := AssessApplicabilityAndRPI(ApplicabilityInput{
		VersionMatched:     true,
		BuildMatched:       true,
		EvidenceConfidence: "high",
		Severity:           "critical",
		AssetCriticality:   "critical",
		ServiceExposed:     true,
		Intel:              IntelMetadata{CISAKEV: true, EPSSScore: 0.9, IntelUpdatedAt: now},
		EvaluatedAt:        now,
	})
	if kev.Applicability != ApplicabilityConfirmedAffected || kev.Score < 85 || kev.IsCompromiseProb {
		t.Fatalf("unexpected KEV confirmed RPI: %+v", kev)
	}

	// Stale intelligence flagged honestly.
	stale := AssessApplicabilityAndRPI(ApplicabilityInput{
		VersionMatched: true,
		Severity:       "high",
		Intel:          IntelMetadata{IntelUpdatedAt: now.Add(-60 * 24 * time.Hour), MaxIntelAgeDays: 30},
		EvaluatedAt:    now,
	})
	if stale.Applicability != ApplicabilityStaleIntel {
		t.Fatalf("expected stale_intelligence, got %+v", stale)
	}

	// Compensating control reduces score compared to unmitigated peer.
	mit := AssessApplicabilityAndRPI(ApplicabilityInput{
		VersionMatched:     true,
		BuildMatched:       true,
		EvidenceConfidence: "high",
		Severity:           "critical",
		AssetCriticality:   "critical",
		ServiceExposed:     true,
		ControlMitigated:   true,
		Intel:              IntelMetadata{CISAKEV: true, EPSSScore: 0.9, IntelUpdatedAt: now},
		EvaluatedAt:        now,
	})
	if mit.Score >= kev.Score {
		t.Fatalf("expected mitigated score (%d) < unmitigated (%d)", mit.Score, kev.Score)
	}
}
