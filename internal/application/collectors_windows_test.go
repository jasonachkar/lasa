//go:build windows

package application

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/config"
)

// TestPlatformEngineWiresAtLeastOneRealWindowsCollector guards against the
// regression this test was written to catch: platformEngine used to return
// Engine{Host: host, Rules: pack, AssessControls: true} with Stages left at
// its nil zero value, so Engine.Scan ran zero collectors on every real
// Windows scan -- all 252 LASA-WIN-* controls always evaluated against an
// empty observation set. This asserts Stages is wired and that the wired
// collector, run for real against the native provider, actually produces
// observations.
func TestPlatformEngineWiresAtLeastOneRealWindowsCollector(t *testing.T) {
	c := config.Default()
	engine, err := platformEngine(c, nil)
	if err != nil {
		t.Fatalf("platformEngine returned an unexpected error: %v", err)
	}
	if len(engine.Stages) == 0 {
		t.Fatal("platformEngine wired zero Stages -- a real Windows scan would run zero collectors and gather zero evidence")
	}

	var collectors []struct {
		id string
	}
	for _, stage := range engine.Stages {
		for _, col := range stage(nil) {
			d := col.Descriptor()
			collectors = append(collectors, struct{ id string }{id: d.ID})

			batch := col.Collect(context.Background())
			if len(batch.Observations) == 0 && batch.Platform == nil {
				t.Errorf("collector %q produced neither observations nor platform info on a real Windows host", d.ID)
			}
		}
	}
	if len(collectors) == 0 {
		t.Fatal("platformEngine's Stages produced zero collector instances")
	}
}
