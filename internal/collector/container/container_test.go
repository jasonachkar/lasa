package container

import (
	"strings"
	"testing"
)

func TestHints(t *testing.T) {
	cases := []struct {
		cgroup string
		want   string
	}{
		{"0::/docker/abc", "docker"},
		{"0::/system.slice/docker-abcdef0123456789.scope", "docker"},
		{"0::/system.slice/docker-id-abcdef123456.scope", "docker"},
		{"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice/cri-containerd-abc.scope", "kubepods"},
		{"12:pids:/kubepods/besteffort/pod123/abc", "kubepods"},
		{"0::/system.slice/cri-containerd-abcdef0123456789.scope", "containerd"},
		{"0::/machine.slice/libpod-abcdef0123456789.scope/container", "libpod"},
		{"0::/lxc.payload.web", "lxc"},
		{"0::/", ""},
		{"0::/system.slice/docker.service", ""},
		{"0::/system.slice/containerd.service", ""},
		{"0::/system.slice/my-docker-monitor.service", ""},
		{"0::/system.slice/my-lxc-backup.service", ""},
	}
	for _, tc := range cases {
		if got := Hint([]string{tc.cgroup}); got != tc.want {
			t.Errorf("Hint(%q) = %q, want %q", tc.cgroup, got, tc.want)
		}
	}
	if Service([]string{"0::/system.slice/sshd.service"}) != "sshd.service" {
		t.Fatal("service missing")
	}
}
func TestOpaqueIdentifierRedaction(t *testing.T) {
	out, changed := Redact([]string{"0::/docker/abcdef0123456789/system.slice/sshd.service"})
	if !changed || strings.Contains(out[0], "abcdef0123456789") || Hint(out) != "docker" || Service(out) != "sshd.service" {
		t.Fatal(out)
	}
	again, _ := Redact([]string{"0::/docker/abcdef0123456789/system.slice/sshd.service"})
	if out[0] != again[0] {
		t.Fatal("redaction not stable")
	}
}
