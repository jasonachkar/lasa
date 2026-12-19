//go:build darwin

package application

import (
	"fmt"
	"os"
	"runtime"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/rules"
)

// Linux is only available on Linux hosts.
func Linux(c config.Config, pack []rules.Rule) (Engine, error) {
	return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: Linux host engine requires Linux AMD64 or ARM64")
}

func platformEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: LASA macOS requires AMD64 or ARM64")
	}
	if err := c.Validate(); err != nil {
		return Engine{}, err
	}
	hostname, _ := os.Hostname()
	host := domain.Host{
		ID:           domain.Hash("lasa.host.darwin/v1", hostname, runtime.GOARCH),
		OS:           "darwin",
		Architecture: runtime.GOARCH,
		Scope:        "Native macOS read-only host assessment within authorized process privileges and TCC visibility.",
	}
	return Engine{Host: host, Rules: pack, AssessControls: true}, nil
}
