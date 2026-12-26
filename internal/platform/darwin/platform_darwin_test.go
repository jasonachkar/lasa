//go:build darwin

package darwin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLiveDarwinHostIntegration(t *testing.T) {
	host, err := NewLiveHost()
	if err != nil {
		t.Fatalf("NewLiveHost: %v", err)
	}
	var reader HostReader = host

	// 1. Live Sysctl
	sc, err := reader.Sysctl()
	if err != nil {
		t.Fatalf("Sysctl: %v", err)
	}
	if sc.OSProductVersion == "" || sc.OSVersion == "" || sc.OSRelease == "" || sc.Machine == "" {
		t.Errorf("expected non-empty sysctl fields, got %+v", sc)
	}
	if sc.BootTime.IsZero() {
		t.Errorf("expected non-zero boot time, got %+v", sc)
	}
	if !strings.HasPrefix(sc.HostID, "darwin-") || len(sc.HostID) != len("darwin-")+32 {
		t.Errorf("unexpected hashed HostID format: %q", sc.HostID)
	}
	if sc.HostID != reader.HostID() {
		t.Errorf("HostID not stable across calls")
	}
	if _, err := unix.SysctlRaw("vm.global_user_wire_limit"); err == nil {
		if _, ok := sc.IntSysctls["vm.global_user_wire_limit"]; !ok {
			t.Error("64-bit sysctl vm.global_user_wire_limit was dropped")
		}
	}
	if _, err := unix.SysctlRaw("net.inet.tcp.rfc1323"); err != nil {
		if classifyDarwinSysctlError(err) == "enoent" {
			if sc.IntSysctlErrors["net.inet.tcp.rfc1323"] != "enoent" {
				t.Errorf("absent sysctl OID was not recorded: %v", sc.IntSysctlErrors["net.inet.tcp.rfc1323"])
			}
		}
	}
	if _, err := unix.SysctlRaw("security.mac.lockdown_mode_state_public"); err != nil {
		if classifyDarwinSysctlError(err) == "eperm" {
			if sc.IntSysctlErrors["security.mac.lockdown_mode_state_public"] != "eperm" {
				t.Errorf("permission-denied sysctl was not recorded: %v", sc.IntSysctlErrors["security.mac.lockdown_mode_state_public"])
			}
		}
	}

	// 2. Live Getfsstat Mounts
	mounts, err := reader.Mounts()
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}
	if len(mounts) == 0 {
		t.Fatal("expected at least one mount from Getfsstat")
	}
	foundRoot := false
	for _, m := range mounts {
		if m.MountPoint == "/" {
			foundRoot = true
			if m.FSType != "apfs" {
				t.Logf("root fstype=%s flags=%#x", m.FSType, m.Flags)
			}
		}
	}
	if !foundRoot {
		t.Error("expected '/' mount in Getfsstat output")
	}

	// 3. Live /System/Library/CoreServices/SystemVersion.plist parsing
	sysVer, err := reader.ReadPlist("/System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		t.Fatalf("ReadPlist(SystemVersion.plist): %v", err)
	}
	if prodVer, ok := PlistString(sysVer, "ProductVersion"); !ok || prodVer == "" {
		t.Errorf("expected ProductVersion in SystemVersion.plist, got %v", sysVer)
	}

	// 4. Live Mach-O inspection of /bin/ls
	lsInfo, err := reader.InspectMachO("/bin/ls")
	if err != nil {
		t.Fatalf("InspectMachO(/bin/ls): %v", err)
	}
	if !lsInfo.PIE || !lsInfo.HasCodeSignature || lsInfo.CodeSignature.SigningID != "com.apple.ls" {
		t.Errorf("unexpected /bin/ls Mach-O info: %+v", lsInfo)
	}

	// 5. Live KERN_PROC_ALL process enumeration (zero subprocesses!)
	procs, _, err := reader.Processes(4096)
	if err != nil {
		t.Fatalf("Processes: %v", err)
	}
	if len(procs) == 0 {
		t.Fatal("expected live processes from KERN_PROC_ALL")
	}
	myPID := int32(os.Getpid())
	foundSelf := false
	for _, pr := range procs {
		if pr.PID == myPID {
			foundSelf = true
			if pr.Comm == "" {
				t.Errorf("expected non-empty Comm for self PID %d", myPID)
			}
		}
	}
	if !foundSelf {
		t.Errorf("expected current test PID %d in KERN_PROC_ALL list (got %d procs)", myPID, len(procs))
	}

	// 6. Live Stat + xattr + O_NOFOLLOW symlink safety + ReadDir
	tmp := t.TempDir()
	fpath := filepath.Join(tmp, "sample.txt")
	if err := os.WriteFile(fpath, []byte("hello-lasa"), 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := unix.Setxattr(fpath, "com.apple.quarantine", []byte("0081;65000000;LASA;"), 0); err != nil {
		t.Fatalf("Setxattr: %v", err)
	}
	linkPath := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(fpath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	st, err := reader.Stat(fpath)
	if err != nil {
		t.Fatalf("Stat(sample): %v", err)
	}
	if !st.IsRegular || st.Quarantine != "0081;65000000;LASA;" || !st.ACLKnown {
		t.Errorf("unexpected Stat(sample): %+v", st)
	}

	lst, err := reader.Stat(linkPath)
	if err != nil || !lst.IsSymlink || lst.SymlinkTarget != fpath {
		t.Errorf("unexpected Stat(symlink): %+v, err=%v", lst, err)
	}
	// ReadFile MUST refuse symlinks (O_NOFOLLOW -> ELOOP)
	if _, err := reader.ReadFile(linkPath, 1024); err == nil {
		t.Error("expected ReadFile on symlink to fail due to O_NOFOLLOW")
	}
	// ReadFile on regular file works and enforces budget
	if raw, err := reader.ReadFile(fpath, 1024); err != nil || string(raw) != "hello-lasa" {
		t.Errorf("ReadFile(sample) = %q, %v", string(raw), err)
	}
	if _, err := reader.ReadFile(fpath, 3); err == nil {
		t.Error("expected ReadFile budget error")
	}
	// ReadDir on tmp works and enforces truncation
	names, trunc, err := reader.ReadDir(tmp, 1)
	if err != nil || !trunc || len(names) != 1 {
		t.Errorf("ReadDir(tmp, 1) = %v, trunc=%v, err=%v", names, trunc, err)
	}
	// ReadXattr on regular file works and enforces budget
	xval, err := reader.ReadXattr(fpath, "com.apple.quarantine", 1024)
	if err != nil || string(xval) != "0081;65000000;LASA;" {
		t.Errorf("ReadXattr = %q, %v", string(xval), err)
	}
	if _, err := reader.ReadXattr(fpath, "com.apple.quarantine", 2); err == nil {
		t.Error("expected ReadXattr budget error")
	}

	// 7. Privacy blocklist enforcement on LiveHost
	blockedPaths := []string{
		"/Users/test/Library/Keychains/login.keychain-db",
		"/Users/test/Library/Mail/V10/Envelope Index",
		"/Users/test/Library/Messages/chat.db",
		"/Users/test/Library/Safari/History.db",
		"/Users/test/Library/Cookies/Cookies.binarycookies",
		"/Users/test/Library/Application Support/Google/Chrome/Default/Login Data",
	}
	for _, bp := range blockedPaths {
		if _, err := reader.ReadFile(bp, 1024); !errors.Is(err, ErrPrivacyBlocked) {
			t.Errorf("ReadFile(%q): expected ErrPrivacyBlocked, got %v", bp, err)
		}
		if _, err := reader.Stat(bp); !errors.Is(err, ErrPrivacyBlocked) {
			t.Errorf("Stat(%q): expected ErrPrivacyBlocked, got %v", bp, err)
		}
		if _, _, err := reader.ReadDir(bp, 10); !errors.Is(err, ErrPrivacyBlocked) {
			t.Errorf("ReadDir(%q): expected ErrPrivacyBlocked, got %v", bp, err)
		}
		if _, err := reader.InspectMachO(bp); !errors.Is(err, ErrPrivacyBlocked) {
			t.Errorf("InspectMachO(%q): expected ErrPrivacyBlocked, got %v", bp, err)
		}
		if _, err := reader.ReadXattr(bp, "any", 1024); !errors.Is(err, ErrPrivacyBlocked) {
			t.Errorf("ReadXattr(%q): expected ErrPrivacyBlocked, got %v", bp, err)
		}
	}
	if _, err := reader.ReadXattr(fpath, "ShadowHashData", 1024); !errors.Is(err, ErrPrivacyBlocked) {
		t.Errorf("expected ErrPrivacyBlocked on ShadowHashData xattr, got %v", err)
	}

	// 8. Error paths & defaults on LiveHost
	if _, err := reader.ReadFile(tmp, 0); err == nil {
		t.Error("expected ReadFile on directory to fail")
	}
	if _, err := reader.InspectMachO(tmp); err == nil {
		t.Error("expected InspectMachO on directory to fail")
	}
	if _, err := reader.ReadPlist(fpath); err == nil {
		t.Error("expected ReadPlist on non-plist text to fail")
	}
	if _, err := reader.ReadXattr(fpath, "com.example.nonexistent", 0); err == nil {
		t.Error("expected ReadXattr on missing attribute to fail")
	}
	if _, _, err := reader.ReadDir(filepath.Join(tmp, "missing"), 0); err == nil {
		t.Error("expected ReadDir on missing dir to fail")
	}
	if p1, trunc1, err := reader.Processes(1); err != nil || len(p1) != 1 || !trunc1 {
		t.Errorf("Processes(1) = len=%d trunc=%v err=%v", len(p1), trunc1, err)
	}
	if _, _, err := reader.Processes(0); err != nil {
		t.Errorf("Processes(0) failed: %v", err)
	}
	if cStringBytes([]byte("abc")) != "abc" {
		t.Error("unexpected cStringBytes without NUL")
	}
}
