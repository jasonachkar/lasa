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

func TestConfigValidateBoundariesAndTraversal(t *testing.T) {
	if def := Default(); def.Profile != "standard" {
		t.Fatalf("expected Default() to return standard profile, got %q", def.Profile)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad profile", func(c *Config) { c.Profile = "turbo" }},
		{"negative depth", func(c *Config) { c.MaxDepth = -1 }},
		{"depth too high", func(c *Config) { c.MaxDepth = 7 }},
		{"sensor duration low", func(c *Config) { c.SensorDuration = 0 }},
		{"sensor duration high", func(c *Config) { c.SensorDuration = 11 * time.Minute }},
		{"timeout low", func(c *Config) { c.Timeout = 0 }},
		{"timeout high", func(c *Config) { c.Timeout = 25 * time.Hour }},
		{"workers low", func(c *Config) { c.Workers = 0 }},
		{"workers high", func(c *Config) { c.Workers = 33 }},
		{"max processes low", func(c *Config) { c.MaxProcesses = 0 }},
		{"max processes high", func(c *Config) { c.MaxProcesses = 65537 }},
		{"max fds low", func(c *Config) { c.MaxFDs = 0 }},
		{"max files high", func(c *Config) { c.MaxFiles = 100001 }},
		{"max read low", func(c *Config) { c.MaxRead = 512 }},
		{"max read high", func(c *Config) { c.MaxRead = 17 << 20 }},
		{"proc relative", func(c *Config) { c.Proc = "proc" }},
		{"proc traversal", func(c *Config) { c.Proc = "/proc/../etc" }},
		{"too many roots", func(c *Config) {
			c.Roots = make([]string, 129)
			for i := range c.Roots {
				c.Roots[i] = "/etc/ssh"
			}
		}},
		{"root bare slash", func(c *Config) { c.Roots = []string{"/"} }},
		{"root relative", func(c *Config) { c.Roots = []string{"etc/ssh"} }},
		{"root traversal", func(c *Config) { c.Roots = []string{"/etc/../root"} }},
		{"offline root relative", func(c *Config) { c.OfflineRoot = "relative/rootfs" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation failure for %s", tc.name)
			}
		})
	}
}
