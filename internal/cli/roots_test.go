package cli

import (
	"slices"
	"testing"

	"github.com/jasonachkar/lasa/internal/config"
)

// A default `lasa scan` must be valid on every OS. On Windows the POSIX default
// roots were rewritten to drive paths, so every default scan failed.
func TestDefaultRootsSurviveResolution(t *testing.T) {
	for _, profile := range []string{"standard", "deep", "container", "sensor"} {
		cfg := config.ForProfile(profile)
		want := slices.Clone(cfg.Roots)
		resolveRoots(cfg.Roots)
		if !slices.Equal(cfg.Roots, want) {
			t.Errorf("%s: default roots rewritten to %v", profile, cfg.Roots)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: default configuration is invalid: %v", profile, err)
		}
	}
}
