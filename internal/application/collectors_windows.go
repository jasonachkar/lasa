//go:build windows

package application

import (
	"crypto/rand"
	"fmt"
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
// Ten collectors are wired across two stages covering all 20 Windows security
// domains (272 catalog observation keys):
//   - Stage 1: PlatformBootCollector, AuthAccountsCollector,
//     DefenderExecAuditCollector, NetworkRemoteTLSCollector,
//     PersistenceIntegritySSHCollector
//   - Stage 2: WritableResourceCollector, HardeningStorageServicesCollector,
//     WorkstationPolicyStorageCollector, WorkloadsVirtAccountsCollector,
//     VulnerabilityCollector
//
// Missing or access-denied registry/SCM/IPHelper evidence — and checks whose
// authoritative native Win32 APIs (WinVerifyTrust, EvtQuery, NetLocalGroupGetMembers,
// BitLocker FVE, IWbemServices) are not yet bound — always emit domain.Unknown
// rather than a fabricated passing result. See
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
	provider := winplat.NewNativeProvider()
	v, err := provider.ReadValue(winplat.HKLM, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	hostID := winplat.InstallationID(v.StringVal)
	stable := err == nil && hostID != ""
	if !stable {
		hostID = domain.Hash("lasa.host.windows/scan-only", rand.Text())
	}
	host := domain.Host{
		ID:           hostID,
		OS:           "windows",
		Architecture: runtime.GOARCH,
		Scope:        "Native Windows read-only host assessment within current process token privileges and ACL visibility.",
	}
	e := Engine{Host: host, Rules: pack, AssessControls: true}
	if !stable {
		e.Diagnostics = []domain.Diagnostic{identityUnavailable()}
	}
	e.Stages = []Stage{
		func(*domain.Snapshot) []collector.Collector {
			return []collector.Collector{
				wincol.PlatformBootCollector{Provider: provider, HostID: hostID},
				wincol.AuthAccountsCollector{Provider: provider, HostID: hostID},
				wincol.DefenderExecAuditCollector{Provider: provider, HostID: hostID},
				wincol.NetworkRemoteTLSCollector{Provider: provider, HostID: hostID},
				wincol.PersistenceIntegritySSHCollector{Provider: provider, HostID: hostID},
			}
		},
		func(*domain.Snapshot) []collector.Collector {
			return []collector.Collector{
				wincol.WritableResourceCollector{Provider: provider, HostID: hostID},
				wincol.HardeningStorageServicesCollector{Provider: provider, HostID: hostID},
				wincol.WorkstationPolicyStorageCollector{Provider: provider, HostID: hostID},
				wincol.WorkloadsVirtAccountsCollector{Provider: provider, HostID: hostID},
				wincol.ExtendedHardeningCollector{Provider: provider, HostID: hostID},
				wincol.V4Collector{Provider: provider, HostID: hostID},
				wincol.VulnerabilityCollector{Provider: provider, HostID: hostID},
			}
		},
	}
	return e, nil
}
