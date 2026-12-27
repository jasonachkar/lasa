package assessment

import "github.com/jasonachkar/lasa/internal/controlspec"

func darwinCatalogPart4() []ControlSpec {
	out := make([]ControlSpec, 0, len(controlspec.DarwinV4))
	for _, it := range controlspec.DarwinV4 {
		eval, expected := buildV4Eval(it, macEvalEq, macEvalNotEq, macEvalMinInt, macEvalMaxInt, macEvalRangeInt, macEvalBool)
		out = append(out, ControlSpec{
			ID:           it.ID,
			Version:      "1",
			Domain:       it.Domain,
			Severity:     it.Severity,
			Title:        it.Title,
			SupportedOS:  darwinOS,
			Expected:     expected,
			Explanation:  "Evaluates observed read-only macOS sysctl, plist, or filesystem evidence for " + it.Key + ".",
			Impact:       "Missing " + it.Domain + " hardening widens local privilege escalation, privacy, or network exposure surface.",
			Remediation:  it.Remediation,
			Verification: "Verify " + it.Key + " satisfies " + expected + ".",
			References:   []string{it.Ref},
			Limitations:  []string{"Evaluated from read-only macOS sysctl, plist, and stat metadata within invoking user/TCC visibility; unavailable evidence yields UNKNOWN."},
			MandatoryIn:  it.Baselines,
			Applicable:   appAlways,
			Evaluate:     eval,
		})
	}
	return out
}
