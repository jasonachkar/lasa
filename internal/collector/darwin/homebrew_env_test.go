package darwin

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// ambientEnvHost is a HostReader that is not a MemoryHost fixture. Collectors
// must still honor process environment evidence on this live-like reader.
type ambientEnvHost struct {
	*darwinplat.MemoryHost
}

func homebrewObservation(t *testing.T, host darwinplat.HostReader, hostID, key string) domain.Observation {
	t.Helper()
	batch := CertsLogsMDMSoftwareCollector{Host: host, HostID: hostID}.Collect(context.Background())
	for _, obs := range batch.Observations {
		if obs.Key == key {
			return obs
		}
	}
	t.Fatalf("missing observation %s", key)
	return domain.Observation{}
}

func TestMemoryHostIgnoresAmbientHomebrewAutoUpdateEnv(t *testing.T) {
	t.Setenv("HOMEBREW_NO_AUTO_UPDATE", "1")
	host := makeHardenedMacFixture()

	for _, reader := range []darwinplat.HostReader{host, ForScan(host)} {
		obs := homebrewObservation(t, reader, host.HostID(), "macos.software.homebrew.autoupdate_enabled")
		if obs.Source == "env:HOMEBREW_NO_AUTO_UPDATE" || obs.Value == "false" {
			t.Fatalf("MemoryHost fixture inherited ambient HOMEBREW_NO_AUTO_UPDATE: %+v", obs)
		}
	}

	snap := runAllCollectors(context.Background(), host, host.HostID())
	results, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-enterprise"})
	for _, result := range results {
		if result.ID == "LASA-MACOS-PKG-006" && result.Status == domain.ControlFail {
			t.Fatalf("ambient HOMEBREW_NO_AUTO_UPDATE failed LASA-MACOS-PKG-006 on a MemoryHost fixture: actual=%q reason=%s", result.Actual, result.Reason)
		}
	}
}

func TestLiveLikeHostHonorsHomebrewAutoUpdateEnv(t *testing.T) {
	t.Setenv("HOMEBREW_NO_AUTO_UPDATE", "1")
	inner := makeHardenedMacFixture()
	inner.Files["/opt/homebrew/.git/config"] = []byte("[core]\n\trepositoryformatversion = 0\n")
	host := ambientEnvHost{MemoryHost: inner}

	for _, reader := range []darwinplat.HostReader{host, ForScan(host)} {
		obs := homebrewObservation(t, reader, inner.HostID(), "macos.software.homebrew.autoupdate_enabled")
		if obs.State != domain.Observed || obs.Value != "false" || obs.Source != "env:HOMEBREW_NO_AUTO_UPDATE" {
			t.Fatalf("live-like host must report disabled auto-update from HOMEBREW_NO_AUTO_UPDATE, got %+v", obs)
		}
	}

	snap := runAllCollectors(context.Background(), host, inner.HostID())
	results, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-enterprise"})
	found := false
	for _, result := range results {
		if result.ID != "LASA-MACOS-PKG-006" {
			continue
		}
		found = true
		if result.Status != domain.ControlFail {
			t.Fatalf("LASA-MACOS-PKG-006 must FAIL when live auto-update is disabled, got %s actual=%q", result.Status, result.Actual)
		}
	}
	if !found {
		t.Fatal("LASA-MACOS-PKG-006 was not evaluated")
	}
}
