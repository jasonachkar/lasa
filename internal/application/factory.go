package application

import (
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/rules"
)

// DefaultEngine returns the native read-only scanning Engine for the current
// operating system (Linux, Windows, or macOS).
func DefaultEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	return platformEngine(c, pack)
}
