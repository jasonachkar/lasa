package graph

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func BenchmarkGraphBuildLargeHost(b *testing.B) {
	now := time.Now().UTC()
	hostID := "h-bench"
	base := domain.Snapshot{
		Host:      domain.Host{ID: hostID, UserNamespace: "user:[4026531837]"},
		Completed: now,
	}
	dirRoot := domain.File{ID: "f-root", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved}
	dirEtc := domain.File{ID: "f-etc", Path: "/etc", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved}
	base.Files = append(base.Files, dirRoot, dirEtc)
	base.Observations = append(base.Observations,
		domain.Fact(dirRoot.ID, "file.metadata", "mode=0755", "/", "filesystem", domain.Observed, now),
		domain.Fact(dirEtc.ID, "file.metadata", "mode=0755", "/etc", "filesystem", domain.Observed, now),
	)
	for i := 0; i < 500; i++ {
		pid := fmt.Sprintf("p-%d", i)
		base.Processes = append(base.Processes, domain.Process{
			ID: pid, StableID: "s-" + pid, PID: i + 1, Name: "svc", Executable: "/usr/bin/svc",
			Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, GID: [4]uint32{1000, 1000, 1000, 1000}},
			Namespaces: map[string]string{"user": "user:[4026531837]", "pid": "pid:[4026531836]", "mnt": "mnt:[4026531840]"},
		})
		base.Observations = append(base.Observations,
			domain.Fact(pid, "identity.euid", "1000", "/proc/status", "process", domain.Observed, now),
			domain.Fact(pid, "namespace.user", "user:[4026531837]", "/proc/ns/user", "process", domain.Observed, now),
			domain.Fact(pid, "namespace.pid", "pid:[4026531836]", "/proc/ns/pid", "process", domain.Observed, now),
			domain.Fact(pid, "namespace.mnt", "mnt:[4026531840]", "/proc/ns/mnt", "process", domain.Observed, now),
		)
	}
	for i := 0; i < 100; i++ {
		fid := fmt.Sprintf("f-%d", i)
		p := fmt.Sprintf("/etc/conf-%d.conf", i)
		base.Files = append(base.Files, domain.File{ID: fid, Path: p, Mode: 0o100644, UID: 0, GID: 0, Kind: "service_config", ACL: domain.NotObserved})
		base.Observations = append(base.Observations, domain.Fact(fid, "file.metadata", "mode=0644", p, "filesystem", domain.Observed, now))
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := base
		snap.Observations = append([]domain.Observation(nil), base.Observations...)
		g, err := Build(&snap)
		if err != nil {
			b.Fatal(err)
		}
		_ = g.TracePathsContext(context.Background(), "p-0", 4, 64)
	}
}
