package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestLinuxV2ControlsPassFailAndNotApplicable(t *testing.T) {
	now := time.Now().UTC()
	// 1. Insecure host with CPU vulns, missing systemd sandboxing, insecure Nginx & PostgreSQL, root GH runner
	badSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-bad"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h-bad", "kernel.cpu_vulns_unmitigated_count", "2", "/sys/devices/system/cpu/vulnerabilities", "kernel", domain.Observed, now),
			domain.Fact("h-bad", "kernel.tainted_unsigned_module", "1", "/proc/sys/kernel/tainted", "kernel", domain.Observed, now),
			domain.Fact("h-bad", "kernel.tainted_out_of_tree_module", "0", "/proc/sys/kernel/tainted", "kernel", domain.Observed, now),
			domain.Fact("h-bad", "svc.systemd_present", "true", "/etc/systemd", "services", domain.Observed, now),
			domain.Fact("h-bad", "svc.missing_no_new_privs_count", "3", "/etc/systemd/system", "services", domain.Observed, now),
			domain.Fact("h-bad", "svc.writable_init_scripts", "1", "/etc/init.d", "services", domain.Observed, now),
			domain.Fact("h-bad", "mac.landlock_enabled", "0", "/sys/kernel/security/lsm", "mac", domain.Observed, now),
			domain.Fact("h-bad", "mac.lockdown_mode", "none", "/sys/kernel/security/lockdown", "mac", domain.Observed, now),
			domain.Fact("h-bad", "persist.writable_extended_hooks", "2", "/etc", "services", domain.Observed, now),
			domain.Fact("h-bad", "workload.nginx.present", "1", "/etc/nginx/nginx.conf", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.nginx.legacy_tls", "1", "/etc/nginx/nginx.conf", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.postgresql.present", "1", "/etc/postgresql", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.postgresql.host_trust_auth", "1", "/etc/postgresql", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.github_runner.present", "1", "process", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.github_runner.running_as_root", "1", "process", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.mongodb.present", "false", "process", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.kafka.present", "false", "process", "workloads", domain.Observed, now),
			domain.Fact("h-bad", "workload.exim.present", "false", "process", "workloads", domain.Observed, now),
		},
	}
	res, _, _ := Evaluate(badSnap, Options{Baseline: "hardened"})
	byID := map[string]domain.ControlResult{}
	for _, r := range res {
		byID[r.ID] = r
	}
	for _, id := range []string{
		"LASA-KRN-026", "LASA-KRN-032", "LASA-SVC-005", "LASA-SVC-018",
		"LASA-MAC-005", "LASA-MAC-006", "LASA-PER-006",
		"LASA-WKL-009", "LASA-WKL-016", "LASA-WKL-042",
	} {
		if byID[id].Status != domain.ControlFail {
			t.Errorf("expected %s FAIL, got %s (%s)", id, byID[id].Status, byID[id].Reason)
		}
	}
	// Workloads NOT installed (e.g., MongoDB, Kafka, Exim) must be NOT_APPLICABLE (never PASS or FAIL!)
	for _, id := range []string{"LASA-WKL-020", "LASA-WKL-027", "LASA-WKL-037"} {
		if byID[id].Status != domain.ControlNotApplicable {
			t.Errorf("expected uninstalled workload control %s NOT_APPLICABLE, got %s", id, byID[id].Status)
		}
	}

	// 2. Secure host produces PASS on those exact controls
	goodSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-good"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h-good", "kernel.cpu_vulns_unmitigated_count", "0", "/sys/devices/system/cpu/vulnerabilities", "kernel", domain.Observed, now),
			domain.Fact("h-good", "kernel.tainted_unsigned_module", "0", "/proc/sys/kernel/tainted", "kernel", domain.Observed, now),
			domain.Fact("h-good", "kernel.tainted_out_of_tree_module", "0", "/proc/sys/kernel/tainted", "kernel", domain.Observed, now),
			domain.Fact("h-good", "svc.systemd_present", "true", "/etc/systemd", "services", domain.Observed, now),
			domain.Fact("h-good", "svc.missing_no_new_privs_count", "0", "/etc/systemd/system", "services", domain.Observed, now),
			domain.Fact("h-good", "svc.writable_init_scripts", "0", "/etc/init.d", "services", domain.Observed, now),
			domain.Fact("h-good", "mac.landlock_enabled", "1", "/sys/kernel/security/lsm", "mac", domain.Observed, now),
			domain.Fact("h-good", "mac.lockdown_mode", "integrity", "/sys/kernel/security/lockdown", "mac", domain.Observed, now),
			domain.Fact("h-good", "persist.writable_extended_hooks", "0", "/etc", "services", domain.Observed, now),
			domain.Fact("h-good", "workload.nginx.present", "1", "/etc/nginx/nginx.conf", "workloads", domain.Observed, now),
			domain.Fact("h-good", "workload.nginx.legacy_tls", "0", "/etc/nginx/nginx.conf", "workloads", domain.Observed, now),
			domain.Fact("h-good", "workload.postgresql.present", "1", "/etc/postgresql", "workloads", domain.Observed, now),
			domain.Fact("h-good", "workload.postgresql.host_trust_auth", "0", "/etc/postgresql", "workloads", domain.Observed, now),
			domain.Fact("h-good", "workload.github_runner.present", "1", "process", "workloads", domain.Observed, now),
			domain.Fact("h-good", "workload.github_runner.running_as_root", "0", "process", "workloads", domain.Observed, now),
		},
	}
	resGood, _, _ := Evaluate(goodSnap, Options{Baseline: "hardened"})
	goodByID := map[string]domain.ControlResult{}
	for _, r := range resGood {
		goodByID[r.ID] = r
	}
	for _, id := range []string{
		"LASA-KRN-026", "LASA-KRN-032", "LASA-SVC-005", "LASA-SVC-018",
		"LASA-MAC-005", "LASA-MAC-006", "LASA-PER-006",
		"LASA-WKL-009", "LASA-WKL-016", "LASA-WKL-042",
	} {
		if goodByID[id].Status != domain.ControlPass {
			t.Errorf("expected %s PASS, got %s (%s)", id, goodByID[id].Status, goodByID[id].Reason)
		}
	}
}
