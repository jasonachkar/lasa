package windows

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

func collectKey(t *testing.T, p winplat.SystemProvider, key string) domain.Observation {
	t.Helper()
	b := (V4Collector{Provider: p, HostID: "w"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == key {
			return o
		}
	}
	t.Fatalf("no observation for %s", key)
	return domain.Observation{}
}

func TestV4AbsentPolicyIsNotConfigured(t *testing.T) {
	it := controlspec.WindowsV4[0]
	o := collectKey(t, winplat.NewMemoryProvider(), it.Key)
	if o.State != domain.Unknown || o.ReasonCode != domain.ReasonNotConfigured {
		t.Fatalf("absent policy = %+v", o)
	}
}

func TestV4AbsentPolicyUsesVerifiedDefault(t *testing.T) {
	it := controlspec.WindowsV4[0]
	prev, had := controlspec.Defaults[it.ID]
	controlspec.Defaults[it.ID] = controlspec.Default{Value: "0", Source: "https://learn.microsoft.com/example"}
	t.Cleanup(func() {
		if had {
			controlspec.Defaults[it.ID] = prev
		} else {
			delete(controlspec.Defaults, it.ID)
		}
	})
	o := collectKey(t, winplat.NewMemoryProvider(), it.Key)
	if o.State != domain.Observed || o.Value != "0" || !o.Derived || o.Assurance != domain.AssuranceDeclaredConfig {
		t.Fatalf("defaulted policy = %+v", o)
	}
	if len(o.Limitations) == 0 {
		t.Fatal("a defaulted value must say so")
	}
}
