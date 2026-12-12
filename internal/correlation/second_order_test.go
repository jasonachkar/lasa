package correlation

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestSecondOrderCrossDomainReasoningClasses(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	h := "h-xdom"
	fact := func(k, v string) domain.Observation {
		return domain.Fact(h, k, v, "test", "test", domain.Observed, now)
	}

	snap := &domain.Snapshot{
		Host: domain.Host{ID: h},
		Observations: []domain.Observation{
			fact("priv.root_equiv_group_members", "1"),
			fact("priv.root_equiv_group_members_detail", "docker:alice"),
			fact("pkg.ldso_unsafe_paths_count", "1"),
			fact("firewall.drift_count", "1"),
			fact("firewall.drift_detail", "IPV4_IPV6_POLICY_ASYMMETRY: IPv4=true IPv6=false"),
			fact("auth.pam_nullok_present", "1"),
			fact("ssh.password_auth", "yes"),
			fact("proc.deleted_executables_count", "2"),
			fact("svc.root_unhardened_count", "3"),
			fact("workload.database_issues_count", "1"),
			fact("kernel.sysctl_persistent_conflicts", "1"),
			fact("cred.unsafe_secret_file_perms", "1"),
			fact("storage.swap_unencrypted_count", "1"),
			fact("svc.writable_unit_files", "1"),
			fact("audit.kernel_enabled", "0"),
			fact("kernel.unsigned_modules_count", "1"),
			fact("firewall.listeners_unassessed_ns_count", "2"),
		},
	}

	EvaluateCrossDomain(snap)

	seen := map[string]bool{}
	for _, f := range snap.Findings {
		seen[f.RuleID] = true
	}
	for i := 3; i <= 15; i++ {
		id := "LASA-XDOM-0"
		if i < 10 {
			id += "0"
		}
		id += string(rune('0'+i/10)) + string(rune('0'+i%10))
		if i < 10 {
			id = "LASA-XDOM-00" + string(rune('0'+i))
		} else {
			id = "LASA-XDOM-0" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		}
		if !seen[id] {
			t.Errorf("expected second-order correlation finding %s, got %v", id, seen)
		}
	}
}
