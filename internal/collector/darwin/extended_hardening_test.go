package darwin

import (
	"context"
	"fmt"
	"os"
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

func TestExtendedHardeningCommentAndDirectiveParsingAccuracy(t *testing.T) {
	mh := darwinplat.NewMemoryHost()
	mh.Files["/etc/pf.conf"] = []byte("scrubbing = bad\nantispoofing = bad\n")
	mh.Files["/etc/pam.d/sudo"] = []byte("auth required pam_opendirectory.so # pam_permit.so\n")
	mh.Stats["/etc/pam.d/sudo"] = darwinplat.FileStat{Path: "/etc/pam.d/sudo", UID: 0, Mode: 0o100644, IsRegular: true}
	mh.Stats["/etc/pam.d/authorization"] = darwinplat.FileStat{Path: "/etc/pam.d/authorization", UID: 0, Mode: 0o100644, IsRegular: true}
	mh.Dirs["/etc/pam.d"] = []string{"login"}
	mh.Files["/etc/pam.d/login"] = []byte("auth required pam_opendirectory.so # nullok\n")
	mh.Files["/etc/sudoers"] = []byte("Defaults_extra logfile=/var/log/fake.log\nDefaults use_pty # !use_pty\nDefaults env_reset_extra # logfile=/var/log/sudo.log\n")
	mh.Files["/etc/asl.conf"] = []byte("# ttl=30 all_max=50M\n> system.log mode=0640\n")

	b := (ExtendedHardeningCollector{Host: mh, HostID: "mac-parse"}).Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}

	checks := map[string]string{
		"macos.firewall.pf.scrub_configured":     "false",
		"macos.firewall.pf.antispoof_configured": "false",
		"macos.pam.no_pam_permit_in_sudo":        "true",
		"macos.pam.no_nullok_in_auth":            "true",
		"macos.accounts.sudo_use_pty":            "true",
		"macos.accounts.sudo_logfile_configured": "false",
		"macos.accounts.sudo_env_reset":          "false",
		"macos.logging.asl_retention_configured": "false",
	}
	for k, want := range checks {
		if o := byKey[k]; o.State != domain.Observed || o.Value != want {
			t.Errorf("%s = (%s, %q), want (observed, %q)", k, o.State, o.Value, want)
		}
	}

	for _, tc := range []struct {
		in   string
		want int
	}{
		{"60", 60},
		{"2m", 120},
		{"1m30s", 90},
		{"1h", 3600},
		{"1d", 86400},
		{"1w", 604800},
		{"-5", -1},
		{"0", 0},
		{"", -1},
	} {
		if got := parseDurationSec(tc.in); got != tc.want {
			t.Errorf("parseDurationSec(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestExtendedHardeningCUPSListenAndXProtectPermissionDenied(t *testing.T) {
	mhBad := darwinplat.NewMemoryHost()
	mhBad.Files["/etc/cups/cupsd.conf"] = []byte("Listen localhost.evil.example:631\n")
	mhBad.StatErrors = map[string]error{"/Library/Apple/System/Library/CoreServices/XProtect.app": os.ErrPermission}
	bBad := (ExtendedHardeningCollector{Host: mhBad, HostID: "mac-cups-bad"}).Collect(context.Background())
	byBad := map[string]domain.Observation{}
	for _, o := range bBad.Observations {
		byBad[o.Key] = o
	}
	if o := byBad["macos.sharing.cups_localhost_only"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("cups localhost lookalike got (%s, %q), want (observed, \"false\")", o.State, o.Value)
	}
	if o := byBad["macos.software.xprotect_daemon_present"]; o.State != domain.Unknown {
		t.Errorf("permission-denied XProtect.app stat got (%s, %q), want unknown", o.State, o.Value)
	}

	mhBadIP := darwinplat.NewMemoryHost()
	mhBadIP.Files["/etc/cups/cupsd.conf"] = []byte("Listen 127.0.0.1.nip.io:631\n")
	bBadIP := (ExtendedHardeningCollector{Host: mhBadIP, HostID: "mac-cups-badip"}).Collect(context.Background())
	for _, o := range bBadIP.Observations {
		if o.Key == "macos.sharing.cups_localhost_only" && (o.State != domain.Observed || o.Value != "false") {
			t.Errorf("cups 127.0.0.1 lookalike got (%s, %q), want (observed, \"false\")", o.State, o.Value)
		}
	}

	mhOK := darwinplat.NewMemoryHost()
	mhOK.Files["/etc/cups/cupsd.conf"] = []byte("Listen localhost:631\nListen 127.0.0.1:631\nListen [::1]:631\nListen /private/var/run/cupsd\n")
	bOK := (ExtendedHardeningCollector{Host: mhOK, HostID: "mac-cups-ok"}).Collect(context.Background())
	byOK := map[string]domain.Observation{}
	for _, o := range bOK.Observations {
		byOK[o.Key] = o
	}
	if o := byOK["macos.sharing.cups_localhost_only"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("cups loopback listeners got (%s, %q), want (observed, \"true\")", o.State, o.Value)
	}
	if o := byOK["macos.software.xprotect_daemon_present"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("missing XProtect.app stat got (%s, %q), want (observed, \"false\")", o.State, o.Value)
	}
}

type wrappedNotExistHost struct {
	*darwinplat.MemoryHost
	readErrs  map[string]error
	dirErrs   map[string]error
	plistErrs map[string]error
}

func (h wrappedNotExistHost) ReadFile(p string, maxBytes int64) ([]byte, error) {
	if err, ok := h.readErrs[p]; ok {
		return nil, err
	}
	return h.MemoryHost.ReadFile(p, maxBytes)
}

func (h wrappedNotExistHost) ReadDir(p string, maxEntries int) ([]string, bool, error) {
	if err, ok := h.dirErrs[p]; ok {
		return nil, false, err
	}
	return h.MemoryHost.ReadDir(p, maxEntries)
}

func (h wrappedNotExistHost) ReadPlist(p string) (map[string]any, error) {
	if err, ok := h.plistErrs[p]; ok {
		return nil, err
	}
	return h.MemoryHost.ReadPlist(p)
}

func TestExtendedHardeningAppSymlinkEscapeAndWrappedNotExist(t *testing.T) {
	mh := darwinplat.NewMemoryHost()
	mh.Dirs["/Applications"] = []string{"Rel.app", "Trav.app", "PrivVar.app", "Exact.app", "Safe.app"}
	mh.Stats["/Applications/Rel.app"] = darwinplat.FileStat{IsSymlink: true, SymlinkTarget: "../tmp/evil.app"}
	mh.Stats["/Applications/Trav.app"] = darwinplat.FileStat{IsSymlink: true, SymlinkTarget: "/Applications/../tmp/evil.app"}
	mh.Stats["/Applications/PrivVar.app"] = darwinplat.FileStat{IsSymlink: true, SymlinkTarget: "/private/var/tmp/evil.app"}
	mh.Stats["/Applications/Exact.app"] = darwinplat.FileStat{IsSymlink: true, SymlinkTarget: "/tmp"}
	mh.Stats["/Applications/Safe.app"] = darwinplat.FileStat{IsSymlink: true, SymlinkTarget: "/System/Applications/Safe.app"}
	mh.StatErrors = map[string]error{
		"/Library/Apple/usr/libexec/oah/libRosettaRuntime": fmt.Errorf("wrap: %w", os.ErrNotExist),
		"/cores": fmt.Errorf("wrap: %w", os.ErrNotExist),
	}
	host := wrappedNotExistHost{
		MemoryHost: mh,
		readErrs: map[string]error{
			"/etc/asl.conf": fmt.Errorf("wrap: %w", os.ErrNotExist),
		},
		dirErrs: map[string]error{
			"/etc/newsyslog.d": fmt.Errorf("wrap: %w", os.ErrNotExist),
		},
	}

	b := (ExtendedHardeningCollector{Host: host, HostID: "mac-sym-wrap"}).Collect(context.Background())
	by := map[string]domain.Observation{}
	for _, o := range b.Observations {
		by[o.Key] = o
	}
	if o := by["macos.apps.applications_symlink_escape_count"]; o.State != domain.Observed || o.Value != "4" {
		t.Errorf("applications_symlink_escape_count got (%s, %q), want (observed, \"4\")", o.State, o.Value)
	}
	for _, key := range []string{
		"macos.storage.cores_dir_not_world_writable",
		"macos.logging.newsyslog_d_perm_valid",
		"macos.logging.asl_retention_configured",
		"macos.software.rosetta_runtime_perm_valid",
	} {
		if o := by[key]; o.State != domain.NotApplicable {
			t.Errorf("%s with wrapped ErrNotExist got (%s, %q), want not_applicable", key, o.State, o.Value)
		}
	}
}

func TestDarwinCollectorsWrappedNotExist(t *testing.T) {
	mh := darwinplat.NewMemoryHost()
	host := wrappedNotExistHost{
		MemoryHost: mh,
		dirErrs: map[string]error{
			"/Library/Extensions":                    fmt.Errorf("wrap: %w", os.ErrNotExist),
			"/Library/Security/SecurityAgentPlugins": fmt.Errorf("wrap: %w", os.ErrNotExist),
			"/Library/Managed Preferences":           fmt.Errorf("wrap: %w", os.ErrNotExist),
		},
	}

	pb := (PlatformBootCollector{Host: host, HostID: "mac-wrap"}).Collect(context.Background())
	pbObs := map[string]domain.Observation{}
	for _, o := range pb.Observations {
		pbObs[o.Key] = o
	}
	if o := pbObs["macos.platform.kext.third_party_count"]; o.State != domain.Observed || o.Value != "0" {
		t.Errorf("kext count with wrapped ErrNotExist got (%s, %q), want (observed, \"0\")", o.State, o.Value)
	}

	pf := (PersistenceFSAppsCollector{Host: host, HostID: "mac-wrap"}).Collect(context.Background())
	pfObs := map[string]domain.Observation{}
	for _, o := range pf.Observations {
		pfObs[o.Key] = o
	}
	if o := pfObs["macos.startup.auth_plugins.unsafe_count"]; o.State != domain.Observed || o.Value != "0" {
		t.Errorf("auth_plugins unsafe_count with wrapped ErrNotExist got (%s, %q), want (observed, \"0\")", o.State, o.Value)
	}

	_, enrolled, err := mdmEnrollment(host)
	if err != nil || enrolled {
		t.Errorf("mdmEnrollment with wrapped ErrNotExist got (enrolled=%v, err=%v), want (false, nil)", enrolled, err)
	}
}
