package darwin

import (
	"context"
	"testing"

	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func credentialObservation(t *testing.T, host darwinplat.HostReader, hostID, key string) (value, source string) {
	t.Helper()
	obs := observationByKey(t, runAllCollectors(context.Background(), host, hostID), key)
	return obs.Value, obs.Source
}

func TestDarwinCredentialObservationContract(t *testing.T) {
	host := makeHardenedMacFixture()
	hostID := host.HostID()

	if value, source := credentialObservation(t, host, hostID, "macos.accounts.pwpolicy.min_length"); value != "14" || source != "/Library/Managed Preferences/com.apple.mobiledevice.passwordpolicy.plist" {
		t.Fatalf("password policy observation changed: value=%q source=%q", value, source)
	}
	if value, _ := credentialObservation(t, host, hostID, "macos.ssh.permit_root_login"); value != "no" {
		t.Fatalf("permit_root_login = %q, want no", value)
	}
	if value, _ := credentialObservation(t, host, hostID, "macos.ssh.password_authentication"); value != "no" {
		t.Fatalf("password_authentication = %q, want no", value)
	}
	if value, _ := credentialObservation(t, host, hostID, "macos.ssh.permit_empty_passwords"); value != "no" {
		t.Fatalf("permit_empty_passwords = %q, want no", value)
	}
	if _, source := credentialObservation(t, host, hostID, "macos.platform.efi.firmware_password_enabled"); source != "sysctl:hw.machine" {
		t.Fatalf("firmware password source = %q, want sysctl:hw.machine", source)
	}

	intel := makeInsecureMacFixture()
	intel.SysctlData.Machine = "x86_64"
	intel.SysctlData.ARM64 = false
	if _, source := credentialObservation(t, intel, intel.HostID(), "macos.platform.efi.firmware_password_enabled"); source != "efi:firmwarepasswd" {
		t.Fatalf("Intel firmware password source = %q, want efi:firmwarepasswd", source)
	}
}

func TestDarwinSSHDefaultsKeepOpenSSHPolicyValues(t *testing.T) {
	host := darwinplat.NewMemoryHost()
	host.SysctlData = darwinplat.SysctlInfo{OSProductVersion: "15.3.1", Machine: "arm64", ARM64: true}
	host.Files["/etc/ssh/sshd_config"] = []byte("Port 22\n")
	host.Stats["/etc/ssh/sshd_config"] = darwinplat.FileStat{Path: "/etc/ssh/sshd_config", Mode: 0o100644, UID: 0, GID: 0, IsRegular: true, ACLKnown: true}

	batch := NetworkSharingSSHCollector{Host: host, HostID: "darwin-ssh-defaults"}.Collect(context.Background())
	got := map[string]string{}
	for _, obs := range batch.Observations {
		got[obs.Key] = obs.Value
	}
	if got["macos.ssh.permit_root_login"] != "prohibit-password" {
		t.Fatalf("default permit_root_login = %q, want prohibit-password", got["macos.ssh.permit_root_login"])
	}
	if got["macos.ssh.password_authentication"] != "yes" {
		t.Fatalf("default password_authentication = %q, want yes", got["macos.ssh.password_authentication"])
	}
	if got["macos.ssh.permit_empty_passwords"] != "no" {
		t.Fatalf("default permit_empty_passwords = %q, want no", got["macos.ssh.permit_empty_passwords"])
	}
}
