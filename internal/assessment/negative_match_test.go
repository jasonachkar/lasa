package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestForbiddenValueIsFoundInsideListsAndStatusLines(t *testing.T) {
	for _, tc := range []struct {
		value, forbidden string
		want             domain.ControlStatus
	}{
		{"aes256-ctr,3des-cbc", "3des-cbc", domain.ControlFail},
		{"+3des-cbc", "3des-cbc", domain.ControlFail},
		{"^ssh-dss,ssh-ed25519", "ssh-dss", domain.ControlFail},
		{"-3des-cbc,aes128-cbc", "3des-cbc", domain.ControlPass},
		{"aes256-gcm@openssh.com,aes256-ctr", "3des-cbc", domain.ControlPass},
		{"!SSLv2, !SSLv3", "SSLv2", domain.ControlPass},
		{"Vulnerable: Clear CPU buffers attempted, no microcode", "Vulnerable", domain.ControlFail},
		{"KVM: Vulnerable", "Vulnerable", domain.ControlFail},
		{"Mitigation: Clear CPU buffers; SMT vulnerable", "Vulnerable", domain.ControlPass},
		{"Not affected", "Vulnerable", domain.ControlPass},
	} {
		now := time.Now()
		ctx := &EvalContext{
			Snapshot: &domain.Snapshot{}, EvalTime: now,
			Obs: map[string]domain.Observation{"k": domain.Fact("h", "k", tc.value, "fixture", "test", domain.Observed, now)},
		}
		if got := evalNotEq("k", tc.forbidden)(ctx).Status; got != tc.want {
			t.Errorf("%q without %q = %s, want %s", tc.value, tc.forbidden, got, tc.want)
		}
	}
}

func TestEnabledKernelFlagsRequireTheirEnabledValue(t *testing.T) {
	want := map[string]string{
		"LASA-LNX-SYS-0629": "1", "LASA-LNX-SYS-0630": "1", "LASA-LNX-SYS-0631": "Y", "LASA-LNX-SYS-0632": "1",
		"LASA-LNX-SYS-0633": "Y", "LASA-LNX-SYS-0634": "Y", "LASA-LNX-SYS-0635": "Y", "LASA-LNX-SYS-0638": "supported",
		"LASA-LNX-SYS-0640": "present", "LASA-LNX-SYS-0641": "absent", "LASA-LNX-SYS-0642": "absent",
	}
	for _, item := range controlspec.LinuxV4 {
		if value, ok := want[item.ID]; ok {
			delete(want, item.ID)
			if item.Eval != controlspec.EvalEq || item.Want != value {
				t.Errorf("%s evaluates %s %q, want eq %q", item.ID, item.Eval, item.Want, value)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("controls not found: %v", want)
	}
}
