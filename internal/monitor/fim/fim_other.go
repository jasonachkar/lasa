//go:build !linux && !darwin && !windows

package fim

import (
	"context"
	"errors"
	"runtime"
	"time"
)

func Watch(_ context.Context, _ Options) (Summary, error) {
	now := time.Now().UTC()
	return Summary{Started: now, Completed: now}, errors.New("HOST_UNSUPPORTED: continuous bounded FIM requires Linux, macOS, or Windows (current OS: " + runtime.GOOS + ")")
}
