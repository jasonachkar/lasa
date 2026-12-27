package assessment

import "github.com/jasonachkar/lasa/internal/controlspec"

func windowsCatalogPart4() []ControlSpec {
	out := make([]ControlSpec, 0, len(controlspec.WindowsV4))
	for _, it := range controlspec.WindowsV4 {
		eval, expected := buildV4Eval(it, winEvalEq, winEvalNotEq, winEvalMinInt, winEvalMaxInt, winEvalRangeInt, winEvalBool)
		out = append(out, ControlSpec{
			ID:           it.ID,
			Version:      "1",
			Domain:       it.Domain,
			Severity:     it.Severity,
			Title:        it.Title,
			SupportedOS:  winSupportedOS,
			Expected:     expected,
			Explanation:  "Evaluates observed read-only Windows Group Policy / registry evidence for " + it.Key + ".",
			Impact:       "Missing " + it.Domain + " hardening expands local privilege escalation or lateral movement surface.",
			Remediation:  it.Remediation,
			Verification: "Verify " + it.Key + " satisfies " + expected + ".",
			References:   []string{it.Ref},
			Limitations:  []string{"Evaluated from read-only HKLM/HKCU registry metadata within current token ACL visibility; absent or denied values yield UNKNOWN."},
			MandatoryIn:  it.Baselines,
			Applicable:   winAppAlways,
			Evaluate:     eval,
		})
	}
	return out
}
