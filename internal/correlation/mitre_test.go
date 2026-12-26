package correlation

import "testing"

func TestMapRuleToMitreIsDefensiveAndClassified(t *testing.T) {
	p := MapRuleToMitre("LASA-WIN-PERS-001", "win-persistence")
	if len(p.AttackTactics) == 0 || p.AttackTactics[0] != "TA0003" || p.Indicator != IndicatorPotentialCompromise {
		t.Fatalf("unexpected persistence mapping: %+v", p)
	}
	if p.Indicator == IndicatorConfirmedIncident {
		t.Fatalf("static mapping must never assert confirmed incident evidence")
	}
	r := MapRuleToMitre("LASA-DEV-NAS-0006", "dev-ransomware")
	if len(r.AttackTactics) == 0 || r.AttackTactics[0] != "TA0040" {
		t.Fatalf("unexpected ransomware mapping: %+v", r)
	}
	l := MapRuleToMitre("LASA-XNET-TRUST-0001", "cross-host-trust")
	if len(l.AttackTactics) == 0 || l.AttackTactics[0] != "TA0008" {
		t.Fatalf("unexpected lateral-movement mapping: %+v", l)
	}
}
