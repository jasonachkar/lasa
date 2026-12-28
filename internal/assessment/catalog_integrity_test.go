package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestDeclaredControlsHaveRegisteredEvaluationPaths(t *testing.T) {
	seen := map[string]string{}
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	empty := &EvalContext{
		Snapshot: &domain.Snapshot{Host: domain.Host{ID: "h", OS: "linux"}, Platform: &domain.PlatformInfo{Environment: "native"}},
		Obs:      map[string]domain.Observation{},
		EvalTime: now,
	}
	for _, spec := range Catalog() {
		if prev, ok := seen[spec.ID]; ok {
			t.Fatalf("duplicate control ID %s in %s and native_host", spec.ID, prev)
		}
		seen[spec.ID] = "native_host"
		if spec.Evaluate == nil {
			t.Fatalf("host control %s has no evaluator", spec.ID)
		}
		if out := spec.Evaluate(empty); out.Status == "" {
			t.Fatalf("host control %s produced no evaluation outcome", spec.ID)
		}
	}
	for _, spec := range controlspec.NetworkDeviceControls {
		if prev, ok := seen[spec.ID]; ok {
			t.Fatalf("duplicate control ID %s in %s and device catalog", spec.ID, prev)
		}
		seen[spec.ID] = string(spec.Category)
		asset := netsec.Asset{ID: "dev-1", Class: netsec.AssetClass(spec.DeviceClass), Enrollment: netsec.EnrollmentImported}
		found := false
		for _, res := range netsec.AssessDeviceControlsAt(asset, now) {
			if res.ControlID == spec.ID {
				found = true
				if res.Status == "" {
					t.Fatalf("device control %s produced empty status", spec.ID)
				}
			}
		}
		if !found {
			t.Fatalf("declared device control %s has no evaluation path for class %s", spec.ID, spec.DeviceClass)
		}
	}
	env := netsec.Environment{GeneratedAt: now}
	cross := netsec.EvaluateCrossAssetControls(env)
	got := map[string]bool{}
	for _, res := range cross {
		got[res.ControlID] = true
		if prev, ok := seen[res.ControlID]; ok {
			t.Fatalf("duplicate control ID %s in %s and cross-asset catalog", res.ControlID, prev)
		}
		seen[res.ControlID] = "cross_asset"
	}
	for _, spec := range controlspec.CrossAssetControls {
		if !got[spec.ID] {
			t.Fatalf("declared cross-asset control %s has no evaluation path", spec.ID)
		}
	}
	host := len(Catalog())
	if host != 2755 {
		t.Fatalf("declared native host controls changed without an explicit catalog review: %d", host)
	}
	if len(controlspec.NetworkDeviceControls) != 54 {
		t.Fatalf("declared network/device controls = %d, want 54", len(controlspec.NetworkDeviceControls))
	}
	if len(controlspec.CrossAssetControls) != 12 {
		t.Fatalf("declared cross-asset controls = %d, want 12", len(controlspec.CrossAssetControls))
	}
}
