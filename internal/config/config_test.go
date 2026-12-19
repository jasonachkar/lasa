//go:build linux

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
