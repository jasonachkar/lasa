package config

import (
	"slices"
	"testing"
	"time"
)

func TestProfileDefaultsAndValidation(t *testing.T) {
	std := ForProfile("standard")
	deep := ForProfile("deep")
	ct := ForProfile("container")
	sens := ForProfile("sensor")

	for _, cfg := range []Config{std, deep, ct, sens} {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("profile %s failed validation: %v", cfg.Profile, err)
		}
	}

	if std.Timeout != 30*time.Second || std.MaxProcesses != 4096 || std.MaxFDs != 512 || std.MaxFiles != 4096 {
		t.Fatalf("standard profile defaults changed unexpectedly: %+v", std)
	}
	if deep.Timeout <= std.Timeout {
		t.Fatalf("deep timeout (%s) must exceed standard timeout (%s)", deep.Timeout, std.Timeout)
	}
	if deep.MaxProcesses <= std.MaxProcesses || deep.MaxFDs <= std.MaxFDs || deep.MaxFiles <= std.MaxFiles {
		t.Fatalf("deep budgets must exceed standard budgets: deep=%+v std=%+v", deep, std)
	}
	if len(deep.Roots) <= len(std.Roots) {
		t.Fatalf("deep roots (%d) must include additional scoped metadata roots beyond standard (%d)", len(deep.Roots), len(std.Roots))
	}
	for _, root := range std.Roots {
		if !slices.Contains(deep.Roots, root) {
			t.Errorf("deep roots missing standard root %s", root)
		}
	}
	for _, forbidden := range []string{"/", "/home", "/var", "/etc", "/etc/shadow", "/root"} {
		if slices.Contains(deep.Roots, forbidden) {
			t.Errorf("deep roots must not include broad or secret root %s", forbidden)
		}
	}
}

func TestCrossPlatformBaselinesValidation(t *testing.T) {
	valid := []string{
		"", "auto",
		"general", "workstation", "server", "hardened", "container", "wsl",
		"windows-workstation", "windows-developer", "windows-enterprise",
		"windows-server", "windows-server-core", "windows-domain-controller",
		"windows-high-security", "windows-cloud-server", "windows-vm",
		"windows-container-host",
		"macos-personal", "macos-developer", "macos-enterprise",
		"macos-high-security", "macos-build-agent", "macos-vm",
		"macos-intel", "macos-apple-silicon",
	}
	for _, b := range valid {
		cfg := ForProfile("standard")
		cfg.Baseline = b
		if err := cfg.Validate(); err != nil {
			t.Errorf("expected baseline %q to be valid, got error: %v", b, err)
		}
	}
	bad := ForProfile("standard")
	bad.Baseline = "plan9-unknown"
	if err := bad.Validate(); err == nil {
		t.Fatal("expected unknown baseline to fail validation")
	}
}
