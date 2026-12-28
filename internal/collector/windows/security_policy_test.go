package windows

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

type policyProvider struct{ *winplat.MemoryProvider }

func (policyProvider) SystemAccess() (map[string]string, error) {
	return map[string]string{"minimumpasswordlength": "14", "enableguestaccount": "0"}, nil
}

func (policyProvider) PrivilegeRights([]string) (map[string]string, error) {
	return map[string]string{"sedebugprivilege": "*S-1-5-32-544,*S-1-5-21-1-2-3-1001", "setcbprivilege": ""}, nil
}

func (policyProvider) AuditSubcategories() (map[string]int, error) {
	return map[string]int{"logon": 3, "logoff": 1, "system integrity": 1}, nil
}

func TestEffectivePolicyIsAssessedWithoutGPOFiles(t *testing.T) {
	b := (WorkloadsVirtAccountsCollector{Provider: policyProvider{winplat.NewMemoryProvider()}, HostID: "w"}).Collect(context.Background())
	got := map[string]domain.Observation{}
	for _, o := range b.Observations {
		got[o.Key] = o
	}
	for key, want := range map[string]string{
		"win.acct.min_password_length":            "14",
		"win.acct.guest_disabled":                 "true",
		"win.acct.excessive_debug_tcb_principals": "1",
		"win.aud.logon_logoff_audited":            "true",
		"win.aud.system_integrity_audited":        "false",
	} {
		if o := got[key]; o.State != domain.Observed || o.Value != want {
			t.Errorf("%s = %q (%s), want %q", key, o.Value, o.State, want)
		}
	}
	if o := got["win.acct.password_complexity"]; o.State != domain.Unknown {
		t.Errorf("complexity is not exposed by the APIs: %+v", o)
	}
}
