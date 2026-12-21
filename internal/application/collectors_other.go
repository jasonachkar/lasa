//go:build !linux && !darwin && !windows

package application

import (
	"fmt"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/rules"
)

func Linux(c config.Config, pack []rules.Rule) (Engine, error) {
	return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: Linux host engine requires Linux AMD64 or ARM64")
}

func platformEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: native host scanning is not supported on this OS")
}
