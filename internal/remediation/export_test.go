package remediation

import (
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestExportConfigAllTargetsAndAuto(t *testing.T) {
	// Pick one real sysctl, one sshd, one macOS plist, and one Windows reg item.
	var lnxSysctl, lnxSSH, macPlist, winReg string
	for _, it := range controlspec.LinuxV4 {
		if lnxSysctl == "" && it.SourceKind == controlspec.LinuxSysctl && it.Eval == controlspec.EvalEq {
			lnxSysctl = it.ID
		}
		if lnxSSH == "" && it.SourceKind == controlspec.LinuxConfigKV && strings.HasSuffix(it.Path, "sshd_config") && it.Eval == controlspec.EvalEq {
			lnxSSH = it.ID
		}
	}
	for _, it := range controlspec.DarwinV4 {
		if macPlist == "" && it.SourceKind == controlspec.MacPlist && it.Eval == controlspec.EvalEq {
			macPlist = it.ID
		}
	}
	for _, it := range controlspec.WindowsV4 {
		if winReg == "" && (it.SourceKind == controlspec.WinRegDWORD || it.SourceKind == controlspec.WinRegString) && it.Eval == controlspec.EvalEq {
			winReg = it.ID
		}
	}

	snap := domain.Snapshot{
		Host: domain.Host{ID: "host-1", OS: "linux"},
		ControlResults: []domain.ControlResult{
			{ID: lnxSysctl, Status: domain.ControlFail},
			{ID: lnxSSH, Status: domain.ControlFail},
			{ID: macPlist, Status: domain.ControlFail},
			{ID: winReg, Status: domain.ControlFail},
		},
	}

	// Auto on linux -> linux-dropins
	lnx, err := ExportConfig(snap, "auto")
	if err != nil || lnx.Target != "linux-dropins" || lnx.Count < 2 {
		t.Fatalf("linux-dropins failed: art=%+v err=%v", lnx, err)
	}
	if !strings.Contains(lnx.Content, lnxSysctl) || !strings.Contains(lnx.Content, lnxSSH) {
		t.Fatalf("expected both failing IDs in linux-dropins:\n%s", lnx.Content)
	}

	// Auto on darwin -> macos-mobileconfig
	snap.Host.OS = "darwin"
	mac, err := ExportConfig(snap, "auto")
	if err != nil || mac.Target != "macos-mobileconfig" || mac.Count < 1 {
		t.Fatalf("macos-mobileconfig failed: art=%+v err=%v", mac, err)
	}
	if !strings.Contains(mac.Content, "<key>PayloadContent</key>") || !strings.Contains(mac.Content, "com.secureobs.lasa.") {
		t.Fatalf("invalid mobileconfig output:\n%s", mac.Content)
	}

	// Deterministic UUIDs across repeated exports
	mac2, err := ExportConfig(snap, "macos-mobileconfig")
	if err != nil || mac2.Content != mac.Content {
		t.Fatalf("expected deterministic mobileconfig output")
	}

	// Auto on windows -> windows-reg
	snap.Host.OS = "windows"
	win, err := ExportConfig(snap, "auto")
	if err != nil || win.Target != "windows-reg" || win.Count < 1 {
		t.Fatalf("windows-reg failed: art=%+v err=%v", win, err)
	}
	if !strings.HasPrefix(win.Content, "Windows Registry Editor Version 5.00") || !strings.Contains(win.Content, winReg) {
		t.Fatalf("invalid .reg output:\n%s", win.Content)
	}

	// Clean snapshot produces zero items with safe headers.
	clean, err := ExportConfig(domain.Snapshot{Host: domain.Host{ID: "clean", OS: "linux"}}, "linux-dropins")
	if err != nil || clean.Count != 0 {
		t.Fatalf("expected 0 items on clean snapshot, got %+v err=%v", clean, err)
	}

	// Invalid target rejected.
	if _, err := ExportConfig(snap, "bogus"); err == nil {
		t.Fatal("expected error for unsupported export target")
	}
}
