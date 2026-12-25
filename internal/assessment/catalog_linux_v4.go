package assessment

import (
	"github.com/jasonachkar/lasa/internal/controlspec"
)

func linuxV4Catalog() []ControlSpec {
	out := make([]ControlSpec, 0, len(controlspec.LinuxV4))
	for _, it := range controlspec.LinuxV4 {
		app := appAlways
		if it.NativeOnly {
			app = appNativeHost
		}
		eval, expected := buildV4Eval(it, evalEq, evalNotEq, evalIntMin, evalIntMax, evalBoolIs)
		out = append(out, ControlSpec{
			ID:           it.ID,
			Version:      "1",
			Domain:       it.Domain,
			Severity:     it.Severity,
			Title:        it.Title,
			Expected:     expected,
			Explanation:  "Evaluates observed read-only Linux host evidence for " + it.Key + ".",
			Impact:       "Missing " + it.Domain + " hardening expands local or network attack surface.",
			Remediation:  it.Remediation,
			Verification: "Verify " + it.Key + " satisfies " + expected + ".",
			References:   []string{it.Ref},
			Limitations:  []string{"Evaluated from read-only local Linux procfs/sysfs/config telemetry within the invoking user's privileges."},
			MandatoryIn:  it.Baselines,
			Applicable:   app,
			Evaluate:     eval,
		})
	}
	return out
}

func buildV4Eval(
	it controlspec.V4Item,
	eqFn func(string, string) func(*EvalContext) evalOutcome,
	neqFn func(string, string) func(*EvalContext) evalOutcome,
	minFn func(string, int) func(*EvalContext) evalOutcome,
	maxFn func(string, int) func(*EvalContext) evalOutcome,
	boolFn func(string, bool) func(*EvalContext) evalOutcome,
) (func(*EvalContext) evalOutcome, string) {
	switch it.Eval {
	case controlspec.EvalBool:
		want := it.Want != "false" && it.Want != "0"
		return boolFn(it.Key, want), it.Key + " = " + it.Want
	case controlspec.EvalNotEq:
		return neqFn(it.Key, it.Want), it.Key + " != " + it.Want
	case controlspec.EvalMin:
		return minFn(it.Key, it.Num), it.Key + " >= " + it.Want
	case controlspec.EvalMax:
		return maxFn(it.Key, it.Num), it.Key + " <= " + it.Want
	default:
		return eqFn(it.Key, it.Want), it.Key + " = " + it.Want
	}
}

func evalNotEq(key, forbidden string) func(*EvalContext) evalOutcome {
	return evalObs(key, func(val string) (bool, string) {
		if val == forbidden {
			return false, "observed forbidden " + key + "=" + val
		}
		return true, "observed " + key + "=" + val + " (not " + forbidden + ")"
	})
}
