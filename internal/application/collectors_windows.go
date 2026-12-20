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
// Seven collectors are wired across two stages:
//   - Stage 1: PlatformBootCollector, AuthAccountsCollector,
//     DefenderExecAuditCollector, NetworkRemoteTLSCollector
//   - Stage 2: WritableResourceCollector, HardeningStorageServicesCollector,
//     VulnerabilityCollector
//
// Missing or access-denied registry/SCM/IPHelper evidence always emits
// domain.Unknown rather than a fabricated passing result. Remaining uncollected
// domains (for example Active Directory DC/ADCS, IIS/SQL workload adapters, and
// NetUserModals/LSA user-rights enumeration) continue to evaluate honestly as
// Unknown until dedicated collectors are added; see
// docs/maintainer/windows-completion-ledger.md.
//
// VulnerabilityCollector uses vuln.WindowsDefaultDBPath() rather than
// c.VulnDBPath because --vuln-db targets the Linux-ecosystem AdvisoryDB schema.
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
				wincol.AuthAccountsCollector{Provider: provider, HostID: hostID},
				wincol.DefenderExecAuditCollector{Provider: provider, HostID: hostID},
				wincol.NetworkRemoteTLSCollector{Provider: provider, HostID: hostID},
			}
		},
		func(*domain.Snapshot) []collector.Collector {
			return []collector.Collector{
				wincol.WritableResourceCollector{Provider: provider, HostID: hostID},
				wincol.HardeningStorageServicesCollector{Provider: provider, HostID: hostID},
				wincol.VulnerabilityCollector{Provider: provider, HostID: hostID},
			}
		},
	}
	return e, nil
}
