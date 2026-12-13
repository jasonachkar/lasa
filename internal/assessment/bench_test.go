package assessment

import (
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func buildLargeHostSnapshot() *domain.Snapshot {
	now := time.Now().UTC()
	s := &domain.Snapshot{
		Host:      domain.Host{ID: "h-large", OS: "linux", Architecture: "amd64", UserNamespace: "user:[4026531837]"},
		Platform:  &domain.PlatformInfo{Environment: "native", DistroID: "ubuntu", DistroVersion: "24.04", IsHostRoot: true},
		Completed: now,
		VulnDB:    &domain.VulnDBStatus{Available: true, DistroCovered: true, AdvisoryCount: 50000, AgeHours: 2},
	}
	for i := 0; i < 1000; i++ {
		s.Processes = append(s.Processes, domain.Process{
			ID: fmt.Sprintf("p-%d", i), StableID: fmt.Sprintf("sp-%d", i), PID: i + 1,
			Name: fmt.Sprintf("worker-%d", i%32), Executable: fmt.Sprintf("/usr/bin/worker-%d", i%32),
			Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, GID: [4]uint32{1000, 1000, 1000, 1000}},
			Namespaces: map[string]string{"user": "user:[4026531837]", "pid": "pid:[4026531836]", "mnt": "mnt:[4026531840]"},
		})
	}
	for i := 0; i < 2000; i++ {
		s.Packages = append(s.Packages, domain.Package{Name: fmt.Sprintf("pkg-%d", i), Version: "1.2.3-1", Manager: "apt"})
	}
	for i := 0; i < 250; i++ {
		s.Files = append(s.Files, domain.File{ID: fmt.Sprintf("f-%d", i), Path: fmt.Sprintf("/etc/app/conf-%d.conf", i), Mode: 0o100644, UID: 0, GID: 0, ACL: domain.NotObserved})
	}
	for i := 0; i < 100; i++ {
		s.Sockets = append(s.Sockets, domain.Socket{ID: fmt.Sprintf("s-%d", i), Protocol: "tcp", Address: "127.0.0.1", Port: uint16(8000 + i), State: "LISTEN"})
	}
	s.Observations = append(s.Observations,
		domain.Fact("h-large", "kernel.randomize_va_space", "2", "/proc/sys/kernel/randomize_va_space", "kernel", domain.Observed, now),
		domain.Fact("h-large", "ssh.installed", "true", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
		domain.Fact("h-large", "ssh.permit_root_login", "no", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
		domain.Fact("h-large", "firewall.active", "true", "netlink:nftables", "firewall", domain.Observed, now),
		domain.Fact("h-large", "pkg.count", "2000", "dpkg", "packages", domain.Observed, now),
	)
	return s
}

func BenchmarkEvaluate252ControlsLargeHost(b *testing.B) {
	snap := buildLargeHostSnapshot()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, _, _ := Evaluate(snap, Options{Baseline: "hardened", EmitFindings: true})
		if len(res) < 250 {
			b.Fatalf("unexpected control count %d", len(res))
		}
	}
}
