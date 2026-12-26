package darwin

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func TestExtendedHardeningCollectorEmptyAndPopulated(t *testing.T) {
	// 1. Empty MemoryHost: must never fabricate passing values for missing evidence.
	empty := darwinplat.NewMemoryHost()
	cEmpty := ExtendedHardeningCollector{Host: empty, HostID: "mac-empty"}
	bEmpty := cEmpty.Collect(context.Background())
	if len(bEmpty.Observations) != 128 {
		t.Fatalf("expected 128 observations from ExtendedHardeningCollector, got %d", len(bEmpty.Observations))
	}

	// 2. Populated MemoryHost verifies live sysctl, socket, plist, and perm observations.
	mh := darwinplat.NewMemoryHost()
	mh.SysctlData = darwinplat.SysctlInfo{
		Machine: "arm64",
		IntSysctls: map[string]int64{
			"security.mac.amfi.force_policy":                0,
			"security.mac.amfi.launch_constraints_enforced": 1,
			"net.inet.ip.forwarding":                        0,
			"net.inet.icmp.drop_redirect":                   1,
		},
	}
	mh.ProcessList = []darwinplat.ProcessEntry{
		{PID: 1, Comm: "launchd"},
		{PID: 2, Comm: "logd"},
		{PID: 3, Comm: "syslogd"},
		{PID: 4, Comm: "timed"},
	}
	mh.Sockets = []darwinplat.SocketEntry{
		{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 5432, State: "LISTEN", PID: 10},
	}
	mh.Files["/etc/ssh/sshd_config"] = []byte("AllowAgentForwarding no\nPermitTunnel no\nCompression no\nHostbasedAuthentication no\nIgnoreRhosts yes\nStrictModes yes\nPermitUserEnvironment no\nUsePAM yes\nDisableForwarding yes\nBanner /etc/banner\nMaxSessions 4\nLoginGraceTime 60\nLogLevel VERBOSE\n")
	mh.Stats["/etc/ssh/sshd_config"] = darwinplat.FileStat{Path: "/etc/ssh/sshd_config", UID: 0, Mode: 0o100644, IsRegular: true}
	mh.Files["/etc/pam.d/sudo"] = []byte("auth required pam_opendirectory.so\n")
	mh.Stats["/etc/pam.d/sudo"] = darwinplat.FileStat{Path: "/etc/pam.d/sudo", UID: 0, Mode: 0o100644, IsRegular: true}

	cPop := ExtendedHardeningCollector{Host: mh, HostID: "mac-pop"}
	bPop := cPop.Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range bPop.Observations {
		byKey[o.Key] = o
	}
	for k, want := range map[string]string{
		"macos.sysctl.security.mac.amfi.force_policy": "0",
		"macos.sysctl.net.inet.ip.forwarding":         "0",
		"macos.ssh.allow_agent_forwarding_no":         "true",
		"macos.ssh.max_sessions":                      "4",
		"macos.pam.no_pam_permit_in_sudo":             "true",
		"macos.logging.logd_running":                  "true",
		"macos.workloads.postgres_unexposed":          "true",
	} {
		o, ok := byKey[k]
		if !ok || o.State != domain.Observed || o.Value != want {
			t.Errorf("key %s = %+v, want Observed=%q", k, o, want)
		}
	}
}

func TestExtendedHardeningClassifiesSysctlOIDAbsenceAndPermissionErrors(t *testing.T) {
	missingOID := darwinplat.NewMemoryHost()
	missingOID.SysctlData = darwinplat.SysctlInfo{
		IntSysctlErrors: map[string]string{"net.inet.ip.forwarding": "enoent"},
	}
	b := (ExtendedHardeningCollector{Host: missingOID, HostID: "mac-ext"}).Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["macos.sysctl.net.inet.ip.forwarding"]; o.State != domain.NotApplicable {
		t.Fatalf("absent sysctl OID should be not applicable, got %+v", o)
	}

	denied := darwinplat.NewMemoryHost()
	denied.SysctlData = darwinplat.SysctlInfo{
		IntSysctlErrors: map[string]string{"security.mac.lockdown_mode_state_public": "eperm"},
	}
	b = (ExtendedHardeningCollector{Host: denied, HostID: "mac-ext"}).Collect(context.Background())
	byKey = map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["macos.sysctl.security.mac.lockdown_mode_state_public"]; o.State != domain.Unknown || o.ReasonCode != domain.ReasonPermissionDenied {
		t.Fatalf("permission-denied sysctl must stay unknown, got %+v", o)
	}
}
