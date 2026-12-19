package darwin

import (
	"debug/macho"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPrivacyBlocklistAndSanitization(t *testing.T) {
	blocked := []string{
		"/Users/alice/Library/Keychains/login.keychain-db",
		"/Library/Keychains/System.keychain",
		"/Users/alice/Library/Mail/V10/Envelope Index",
		"/Users/alice/Library/Messages/chat.db",
		"/Users/alice/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
		"/Users/alice/Library/Safari/History.db",
		"/Users/alice/Library/Cookies/Cookies.binarycookies",
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data",
		"/Users/alice/Library/Application Support/Firefox/Profiles/abc/logins.json",
		"/Users/alice/Library/Application Support/Firefox/Profiles/abc/key4.db",
		"/Users/alice/.ssh/id_ed25519",
		"/Users/alice/.aws/credentials",
		"/Users/alice/.netrc",
		"/var/db/dslocal/ShadowHashData",
	}
	for _, p := range blocked {
		if !IsPrivacyBlockedPath(p) {
			t.Errorf("expected path %q to be privacy-blocked", p)
		}
	}

	allowed := []string{
		"",
		"/System/Library/CoreServices/SystemVersion.plist",
		"/Library/LaunchDaemons/com.example.plist",
		"/Library/Preferences/com.apple.alf.plist",
		"/Applications/Safari.app/Contents/Info.plist",
		"/bin/ls",
		"/var/db/dslocal/nodes/Default/users/alice.plist",
	}
	for _, p := range allowed {
		if IsPrivacyBlockedPath(p) {
			t.Errorf("expected path %q NOT to be privacy-blocked", p)
		}
	}

	rawDict := map[string]any{
		"name":           "alice",
		"ShadowHashData": []byte("secret"),
		"KerberosKeys":   []byte("secret"),
		"nested": map[string]any{
			"Password": "secret",
			"safe":     true,
		},
	}
	clean := SanitizePlistDict(rawDict)
	if _, ok := clean["ShadowHashData"]; ok {
		t.Error("ShadowHashData must be stripped")
	}
	if _, ok := clean["KerberosKeys"]; ok {
		t.Error("KerberosKeys must be stripped")
	}
	nested, ok := PlistDict(clean, "nested")
	if !ok || nested["safe"] != true {
		t.Fatalf("expected nested safe key, got %v", nested)
	}
	if _, ok := nested["Password"]; ok {
		t.Error("nested Password must be stripped")
	}
	if SanitizePlistDict(nil) != nil {
		t.Error("SanitizePlistDict(nil) should return nil")
	}
}

func TestMemoryHostFullInterface(t *testing.T) {
	mh := NewMemoryHost()
	mh.SysctlData = SysctlInfo{
		OSProductVersion: "15.2",
		OSVersion:        "24C101",
		OSRelease:        "24.2.0",
		Machine:          "arm64",
		Model:            "Mac15,6",
		ARM64:            true,
	}
	mh.MountList = []MountInfo{
		{MountPoint: "/", Device: "/dev/disk3s1s1", FSType: "apfs", ReadOnly: true, SealedRoot: true},
	}
	plistXML := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>ProductVersion</key><string>15.2</string><key>ShadowHashData</key><string>redact-me</string></dict></plist>`)
	mh.Files["/System/Library/CoreServices/SystemVersion.plist"] = plistXML
	mh.Dirs["/Library/LaunchDaemons"] = []string{"b.plist", "a.plist", "c.plist"}
	mh.Stats["/Library/LaunchDaemons"] = FileStat{Path: "/Library/LaunchDaemons", Mode: 0o040755, IsDir: true, ACLKnown: true}
	mh.Xattrs["/Applications/Demo.app"] = map[string][]byte{
		"com.apple.quarantine": []byte("0083;65000000;Safari;"),
	}
	rawBin := buildSyntheticMachO64(macho.CpuArm64, MHFlagPIE, nil, []string{"/usr/lib/libSystem.B.dylib"}, nil, nil)
	mh.Files["/usr/local/bin/demo"] = rawBin
	mh.MachOInfo["/usr/local/bin/cached"] = MachOSecurityInfo{PIE: true, HasCodeSignature: true}
	mh.ProcessList = []ProcessEntry{
		{PID: 1, PPID: 0, UID: 0, Comm: "launchd"},
		{PID: 42, PPID: 1, UID: 501, Comm: "lasa"},
	}

	// Verify HostReader interface satisfaction
	var reader HostReader = mh

	sc, err := reader.Sysctl()
	if err != nil || sc.OSProductVersion != "15.2" || !strings.HasPrefix(sc.HostID, "darwin-") {
		t.Fatalf("Sysctl() = %+v, %v", sc, err)
	}
	// Deterministic HostID
	if reader.HostID() != sc.HostID {
		t.Fatalf("HostID mismatch: %q vs %q", reader.HostID(), sc.HostID)
	}

	mounts, err := reader.Mounts()
	if err != nil || len(mounts) != 1 || !mounts[0].SealedRoot {
		t.Fatalf("Mounts() = %+v, %v", mounts, err)
	}

	// Stat file, explicit stat, dir fallback, missing, and privacy blocked
	if st, err := reader.Stat("/System/Library/CoreServices/SystemVersion.plist"); err != nil || !st.IsRegular {
		t.Fatalf("Stat file = %+v, %v", st, err)
	}
	if st, err := reader.Stat("/Library/LaunchDaemons"); err != nil || !st.IsDir {
		t.Fatalf("Stat dir = %+v, %v", st, err)
	}
	if _, err := reader.Stat("/nonexistent"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}
	if _, err := reader.Stat("/Users/a/Library/Mail/x"); !errors.Is(err, ErrPrivacyBlocked) {
		t.Fatalf("expected ErrPrivacyBlocked, got %v", err)
	}

	// ReadFile & ReadPlist
	if _, err := reader.ReadFile("/System/Library/CoreServices/SystemVersion.plist", 4); err == nil {
		t.Fatal("expected budget exceeded error")
	}
	if _, err := reader.ReadFile("/Users/a/Library/Keychains/login.keychain-db", 1024); !errors.Is(err, ErrPrivacyBlocked) {
		t.Fatalf("expected ErrPrivacyBlocked on keychain, got %v", err)
	}
	dict, err := reader.ReadPlist("/System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		t.Fatalf("ReadPlist: %v", err)
	}
	if v, ok := PlistString(dict, "ProductVersion"); !ok || v != "15.2" {
		t.Fatalf("ProductVersion = %q, %v", v, ok)
	}
	if _, ok := dict["ShadowHashData"]; ok {
		t.Fatal("ShadowHashData must be sanitized by ReadPlist")
	}

	// ReadDir truncation & sorting
	names, trunc, err := reader.ReadDir("/Library/LaunchDaemons", 2)
	if err != nil || !trunc || len(names) != 2 || names[0] != "a.plist" || names[1] != "b.plist" {
		t.Fatalf("ReadDir = %v, trunc=%v, err=%v", names, trunc, err)
	}
	if _, _, err := reader.ReadDir("/Users/a/Library/Messages", 10); !errors.Is(err, ErrPrivacyBlocked) {
		t.Fatalf("expected ErrPrivacyBlocked on Messages dir, got %v", err)
	}

	// ReadXattr
	q, err := reader.ReadXattr("/Applications/Demo.app", "com.apple.quarantine", 1024)
	if err != nil || !strings.Contains(string(q), "Safari") {
		t.Fatalf("ReadXattr = %q, %v", string(q), err)
	}
	if _, err := reader.ReadXattr("/Applications/Demo.app", "ShadowHashData", 1024); !errors.Is(err, ErrPrivacyBlocked) {
		t.Fatalf("expected ErrPrivacyBlocked on ShadowHashData xattr, got %v", err)
	}
	if _, err := reader.ReadXattr("/Applications/Demo.app", "com.apple.quarantine", 2); err == nil {
		t.Fatal("expected xattr budget error")
	}

	// InspectMachO (both parsed from Files and cached in MachOInfo)
	if mi, err := reader.InspectMachO("/usr/local/bin/demo"); err != nil || !mi.PIE {
		t.Fatalf("InspectMachO(demo) = %+v, %v", mi, err)
	}
	if mi, err := reader.InspectMachO("/usr/local/bin/cached"); err != nil || !mi.HasCodeSignature {
		t.Fatalf("InspectMachO(cached) = %+v, %v", mi, err)
	}
	if _, err := reader.InspectMachO("/Users/a/Library/Safari/History.db"); !errors.Is(err, ErrPrivacyBlocked) {
		t.Fatalf("expected ErrPrivacyBlocked on History.db, got %v", err)
	}

	// Processes truncation
	procs, ptrunc, err := reader.Processes(1)
	if err != nil || !ptrunc || len(procs) != 1 || procs[0].PID != 1 {
		t.Fatalf("Processes(1) = %+v, trunc=%v, err=%v", procs, ptrunc, err)
	}
	procsAll, ptruncAll, err := reader.Processes(0)
	if err != nil || ptruncAll || len(procsAll) != 2 {
		t.Fatalf("Processes(0) = %+v, trunc=%v, err=%v", procsAll, ptruncAll, err)
	}

	// Additional MemoryHost edge paths
	mh.HostIDValue = "custom-id"
	if reader.HostID() != "custom-id" {
		t.Fatalf("expected custom HostID, got %q", reader.HostID())
	}
	mh.Dirs["/implicit-dir"] = []string{"x"}
	if st, err := reader.Stat("/implicit-dir"); err != nil || !st.IsDir {
		t.Fatalf("expected implicit dir stat, got %+v, %v", st, err)
	}
	if _, err := reader.ReadFile("/missing", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}
	mh.Files["/bad.plist"] = []byte("not-a-plist")
	if _, err := reader.ReadPlist("/bad.plist"); err == nil {
		t.Fatal("expected ReadPlist parse error")
	}
	if _, _, err := reader.ReadDir("/missing", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist on ReadDir, got %v", err)
	}
	if _, err := reader.ReadXattr("/missing", "k", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist on ReadXattr path, got %v", err)
	}
	if _, err := reader.ReadXattr("/Applications/Demo.app", "missing-attr", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist on ReadXattr key, got %v", err)
	}
	if _, err := reader.InspectMachO("/missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist on InspectMachO, got %v", err)
	}
	if normalizeFixturePath("") != "" {
		t.Error("expected empty normalizeFixturePath")
	}
}
