//go:build windows

package application

import (
	"fmt"
	"os"
	"runtime"

	"github.com/jasonachkar/lasa/internal/collector"
	wincol "github.com/jasonachkar/lasa/internal/collector/windows"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
	"github.com/jasonachkar/lasa/internal/rules"
)

// Linux is only available on Linux hosts.
func Linux(c config.Config, pack []rules.Rule) (Engine, error) {
	return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: Linux host engine requires Linux AMD64 or ARM64")
}

// platformEngine builds the native, read-only, zero-subprocess Windows engine.
//
// Three collectors exist today (PlatformBootCollector, WritableResourceCollector,
// VulnerabilityCollector) -- see docs/maintainer/windows-completion-ledger.md.
// Until this function wired the first one in, Engine.Scan ran zero collectors
// on Windows: Stages was left at its nil zero value, so every one of the 252
// LASA-WIN-* controls always evaluated against an empty observation set
// (Unknown, never a false PASS, but also never actually collected). This is
// a necessary floor, not a claim that Windows collection is complete --
// most control domains (ACCT, AUDIT, AUTH, DEF, EXEC, POL, REM, SMB, STOR,
// TLS, VIRT, WKL) still have no collector emitting their observation keys
// at all. VulnerabilityCollector uses vuln.WindowsDefaultDBPath() rather
// than c.VulnDBPath: that field's existing flag (--vuln-db) is documented
// generically but its default and every real caller so far are the
// Linux-ecosystem AdvisoryDB schema, which WindowsAdvisoryDB is not
// compatible with -- repurposing it here would silently point a user's
// --vuln-db override at the wrong schema.
func platformEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: LASA Windows requires AMD64 or ARM64")
	}
	if err := c.Validate(); err != nil {
		return Engine{}, err
	}
	if c.OfflineRoot != "" {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: --offline-root scanning is currently Linux-only")
	}
	hostname, _ := os.Hostname()
	hostID := domain.Hash("lasa.host.windows/v1", hostname, runtime.GOARCH)
	host := domain.Host{
		ID:           hostID,
		OS:           "windows",
		Architecture: runtime.GOARCH,
		Scope:        "Native Windows read-only host assessment within current process token privileges and ACL visibility.",
	}
	provider := winplat.NewNativeProvider()
	e := Engine{Host: host, Rules: pack, AssessControls: true}
	e.Stages = []Stage{
		func(*domain.Snapshot) []collector.Collector {
			return []collector.Collector{
				wincol.PlatformBootCollector{Provider: provider, HostID: hostID},
				wincol.WritableResourceCollector{Provider: provider, HostID: hostID},
				wincol.VulnerabilityCollector{Provider: provider, HostID: hostID},
			}
		},
	}
	return e, nil
}
