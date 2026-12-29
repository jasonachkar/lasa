package darwin

import (
	"context"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

const (
	localPower  = "/Library/Preferences/SystemConfiguration/com.apple.PowerManagement.plist"
	hostPower   = "/Library/Preferences/com.apple.PowerManagement.00000000-SYNTHETIC.plist"
	hostPowerID = "com.apple.PowerManagement.00000000-SYNTHETIC.plist"
)

func powerDicts(ac, battery string) []byte {
	entry := func(name, value string) string {
		if value == "" {
			return "<key>" + name + "</key><dict><key>Sleep On Power Button</key><integer>1</integer></dict>"
		}
		return "<key>" + name + "</key><dict><key>DestroyFVKeyOnStandby</key><integer>" + value + "</integer></dict>"
	}
	return xmlPlist(entry("AC Power", ac) + entry("Battery Power", battery))
}

func evaluatePower(t *testing.T, host *darwinplat.MemoryHost) domain.ControlResult {
	t.Helper()
	snap := runAllCollectors(context.Background(), host, "host-synthetic")
	results, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-high-security"})
	for _, r := range results {
		if r.ID == "LASA-MACOS-STOR-004" {
			return r
		}
	}
	t.Fatal("LASA-MACOS-STOR-004 was not evaluated")
	return domain.ControlResult{}
}

func outcomes(r domain.ControlResult) string {
	var parts []string
	for _, o := range r.ResourceOutcomes {
		parts = append(parts, o.ResourceName+"="+string(o.Status))
	}
	return strings.Join(parts, ",")
}

func TestKeyDestructionRequiresEveryPowerProfile(t *testing.T) {
	for _, tt := range []struct {
		name, ac, battery string
		status            domain.ControlStatus
		profiles          string
	}{
		{"battery off", "1", "0", domain.ControlFail, "AC Power=PASS,Battery Power=FAIL"},
		{"ac off", "0", "1", domain.ControlFail, "AC Power=FAIL,Battery Power=PASS"},
		{"both on", "1", "1", domain.ControlPass, "AC Power=PASS,Battery Power=PASS"},
		{"both off", "0", "0", domain.ControlFail, "AC Power=FAIL,Battery Power=FAIL"},
		{"battery omitted", "1", "", domain.ControlUnknown, "AC Power=PASS,Battery Power=UNKNOWN"},
		{"battery omitted, ac off", "0", "", domain.ControlFail, "AC Power=FAIL,Battery Power=UNKNOWN"},
		{"both omitted", "", "", domain.ControlUnknown, "AC Power=UNKNOWN,Battery Power=UNKNOWN"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			host := darwinplat.NewMemoryHost()
			host.Files[localPower] = powerDicts(tt.ac, tt.battery)
			r := evaluatePower(t, host)
			if r.Status != tt.status || outcomes(r) != tt.profiles {
				t.Fatalf("got %s %s (%s), want %s %s", r.Status, outcomes(r), r.Reason, tt.status, tt.profiles)
			}
			if r.Version != "2" {
				t.Fatalf("rule version %q", r.Version)
			}
		})
	}
}

func TestKeyDestructionSourcePrecedence(t *testing.T) {
	both := func() *darwinplat.MemoryHost {
		host := darwinplat.NewMemoryHost()
		host.Files[localPower] = powerDicts("1", "1")
		host.Dirs["/Library/Preferences"] = []string{hostPowerID}
		host.Files[hostPower] = powerDicts("1", "0")
		return host
	}

	r := evaluatePower(t, both())
	if r.Status != domain.ControlUnknown || r.ReasonCode != domain.ReasonConflictingEvidence || outcomes(r) != "AC Power=PASS,Battery Power=UNKNOWN" {
		t.Fatalf("disagreeing local files: %s %s %s", r.Status, r.ReasonCode, outcomes(r))
	}
	if reason := r.ResourceOutcomes[1].Reason; !strings.Contains(reason, hostPower+"=0") || !strings.Contains(reason, localPower+"=1") {
		t.Fatalf("conflict does not name both sources: %q", reason)
	}

	managed := both()
	managed.Files[managedPowerPlist] = powerDicts("1", "1")
	if r := evaluatePower(t, managed); r.Status != domain.ControlPass {
		t.Fatalf("managed preferences should decide: %s %s", r.Status, r.Reason)
	}

	unreadable := darwinplat.NewMemoryHost()
	unreadable.Files[localPower] = powerDicts("0", "0")
	unreadable.Files[managedPowerPlist] = []byte("not a plist")
	if r := evaluatePower(t, unreadable); r.Status != domain.ControlUnknown {
		t.Fatalf("an unreadable managed source can override local values: %s %s", r.Status, r.Reason)
	}
}

func TestKeyDestructionMissingSourceAndVirtualMachine(t *testing.T) {
	r := evaluatePower(t, darwinplat.NewMemoryHost())
	if r.Status != domain.ControlUnknown {
		t.Fatalf("no preference file: %s", r.Status)
	}
	host := darwinplat.NewMemoryHost()
	host.SysctlData.Model = "VirtualMac2,1"
	host.Files[localPower] = powerDicts("0", "0")
	if r := evaluatePower(t, host); r.Status != domain.ControlNotApplicable {
		t.Fatalf("virtual machine: %s %s", r.Status, r.Reason)
	}
}
