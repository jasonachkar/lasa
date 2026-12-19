package scoring

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestSecurityScoreFactorsAndMonotonicity(t *testing.T) {
	cases := []struct {
		name       string
		severity   string
		exposure   domain.Exposure
		privileged bool
		wantScore  int
		wantNames  []string
	}{
		{
			name:       "informational unexposed unprivileged",
			severity:   "informational",
			exposure:   domain.UnknownExposure,
			privileged: false,
			wantScore:  10,
			wantNames:  []string{"severity"},
		},
		{
			name:       "low potential unprivileged",
			severity:   "low",
			exposure:   domain.Potential,
			privileged: false,
			wantScore:  35,
			wantNames:  []string{"severity", "potential_exposure"},
		},
		{
			name:       "medium confirmed unprivileged",
			severity:   "medium",
			exposure:   domain.Confirmed,
			privileged: false,
			wantScore:  60,
			wantNames:  []string{"severity", "confirmed_exposure"},
		},
		{
			name:       "high confirmed privileged",
			severity:   "high",
			exposure:   domain.Confirmed,
			privileged: true,
			wantScore:  85,
			wantNames:  []string{"severity", "confirmed_exposure", "initial_namespace_privilege"},
		},
		{
			name:       "critical confirmed privileged reaches maximum 100",
			severity:   "critical",
			exposure:   domain.Confirmed,
			privileged: true,
			wantScore:  100,
			wantNames:  []string{"severity", "confirmed_exposure", "initial_namespace_privilege"},
		},
		{
			name:       "unknown severity uses negative rank baseline",
			severity:   "unknown-custom",
			exposure:   domain.UnknownExposure,
			privileged: false,
			wantScore:  -5,
			wantNames:  []string{"severity"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, factors := Score(tc.severity, tc.exposure, tc.privileged)
			if score != tc.wantScore {
				t.Fatalf("Score(%q, %q, %v) = %d, want %d (factors=%+v)", tc.severity, tc.exposure, tc.privileged, score, tc.wantScore, factors)
			}
			sum := 0
			for i, f := range factors {
				sum += f.Contribution
				if f.Reason == "" {
					t.Errorf("factor %q missing reason", f.Name)
				}
				if i < len(tc.wantNames) && f.Name != tc.wantNames[i] {
					t.Errorf("factor[%d].Name = %q, want %q", i, f.Name, tc.wantNames[i])
				}
			}
			if len(factors) != len(tc.wantNames) {
				t.Errorf("len(factors) = %d, want %d (%+v)", len(factors), len(tc.wantNames), factors)
			}
			if sum != score {
				t.Errorf("factor sum %d != score %d", sum, score)
			}
			if score > 100 {
				t.Errorf("score %d exceeded 100 cap", score)
			}
		})
	}

	// Verify confirmed exposure strictly outranks potential exposure, which strictly outranks unknown.
	sUnk, _ := Score("medium", domain.UnknownExposure, false)
	sPot, _ := Score("medium", domain.Potential, false)
	sConf, _ := Score("medium", domain.Confirmed, false)
	if !(sUnk < sPot && sPot < sConf) {
		t.Fatalf("exposure ordering broken: unknown=%d potential=%d confirmed=%d", sUnk, sPot, sConf)
	}
}
