package assessment

import (
	"slices"
	"testing"
)

func TestCollectorPlanIsTotalAndSelective(t *testing.T) {
	for _, os := range []string{"linux", "darwin", "windows"} {
		for _, s := range CatalogForOS(os) {
			plan := s.Collectors()
			if len(plan) == 0 || !slices.IsSorted(plan) || slices.Contains(plan, "") {
				t.Errorf("missing or invalid dependency for %s", s.ID)
			}
		}
	}
	for id, want := range map[string][]string{
		"LASA-KRN-001":              {"kernel", "platform"},
		"LASA-LNX-CFG-0498":         {"hardening-v4", "network", "packages", "platform", "process", "services", "workloads"},
		"LASA-WIN-AUTH-010":         {"win-auth-accounts", "win-platform-boot", "win-workloads-virt-accounts"},
		"LASA-WIN-VIRT-006":         {"win-hardening-storage-services", "win-platform-boot", "win-workloads-virt-accounts"},
		"LASA-MACOS-GK-009":         {"darwin-persistence-fs-apps", "darwin-platform-boot"},
		"LASA-MACOS-BOOT-001":       {"darwin-platform-boot"},
		"LASA-NET-018":              {"firewall", "network", "platform", "process"},
		"LASA-WKL-001":              {"network", "packages", "platform", "process", "services", "workloads"},
		"LASA-WIN-UNREGISTERED-001": nil,
	} {
		got := (ControlSpec{ID: id}).Collectors()
		if !slices.Equal(got, want) {
			t.Errorf("%s collectors = %q, want %q", id, got, want)
		}
	}
}
