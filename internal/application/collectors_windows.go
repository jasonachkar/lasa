//go:build windows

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
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: LASA Windows requires AMD64 or ARM64")
	}
	if err := c.Validate(); err != nil {
		return Engine{}, err
	}
	hostname, _ := os.Hostname()
	host := domain.Host{
		ID:           domain.Hash("lasa.host.windows/v1", hostname, runtime.GOARCH),
		OS:           "windows",
		Architecture: runtime.GOARCH,
		Scope:        "Native Windows read-only host assessment within current process token privileges and ACL visibility.",
	}
	return Engine{Host: host, Rules: pack, AssessControls: true}, nil
}
