//go:build darwin

package application

import (
	"fmt"
	"runtime"

	"github.com/jasonachkar/lasa/internal/collector"
	darwincol "github.com/jasonachkar/lasa/internal/collector/darwin"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
	"github.com/jasonachkar/lasa/internal/rules"
)

// Linux is only available on Linux hosts.
func Linux(c config.Config, pack []rules.Rule) (Engine, error) {
	return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: Linux host engine requires Linux AMD64 or ARM64")
}

// platformEngine builds the native, read-only, zero-subprocess macOS engine.
// All six collectors share one live HostReader; every collector reports
// missing or TCC-restricted evidence as Unknown and never as a passing result.
// VulnerabilityCollector closes a real gap found while working on the
// Windows equivalent this session: vuln.MatchMacOS had no caller anywhere
// in the application, so LASA-MACOS-PKG-001/002 always evaluated Unknown
// regardless of host state or database presence.
func platformEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: LASA macOS requires AMD64 or ARM64")
	}
	if err := c.Validate(); err != nil {
		return Engine{}, err
	}
	if c.OfflineRoot != "" {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: --offline-root scanning is currently Linux-only")
	}
	live, err := darwinplat.NewLiveHost()
	if err != nil {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: native macOS host reader unavailable: %w", err)
	}
	hostID := live.HostID()
	host := domain.Host{
		ID:           hostID,
		OS:           "darwin",
		Architecture: runtime.GOARCH,
		Scope:        "Native macOS read-only host assessment within the invoking user's privileges and TCC visibility; privileged or TCC-protected evidence is reported as unknown.",
	}
	if sys, serr := live.Sysctl(); serr == nil {
		host.Kernel = sys.OSRelease
		label := "macOS " + sys.OSProductVersion
		if sys.OSVersion != "" {
			label += " (" + sys.OSVersion + ")"
		}
		host.Distribution = label
	}
	e := Engine{Host: host, Rules: pack, AssessControls: true}
	if !live.StableIdentity() {
		e.Diagnostics = []domain.Diagnostic{identityUnavailable()}
	}
	e.Stages = []Stage{
		func(*domain.Snapshot) []collector.Collector {
			reader := darwincol.ForScan(live)
			return []collector.Collector{
				darwincol.PlatformBootCollector{Host: reader, HostID: hostID},
				darwincol.AccountsStoragePrivacyCollector{Host: reader, HostID: hostID},
				darwincol.NetworkSharingSSHCollector{Host: reader, HostID: hostID},
				darwincol.PersistenceFSAppsCollector{Host: reader, HostID: hostID},
				darwincol.CertsLogsMDMSoftwareCollector{Host: reader, HostID: hostID},
				darwincol.ExtendedHardeningCollector{Host: reader, HostID: hostID},
				darwincol.V4Collector{Host: reader, HostID: hostID},
				darwincol.VulnerabilityCollector{Host: reader, HostID: hostID},
			}
		},
	}
	return e, nil
}
