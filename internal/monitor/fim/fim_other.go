//go:build !linux

package fim

import (
	"context"
	"errors"
	"time"
)

func Watch(_ context.Context, _ Options) (Summary, error) {
	now := time.Now().UTC()
	return Summary{Started: now, Completed: now}, errors.New("HOST_UNSUPPORTED: continuous inotify FIM requires Linux")
}
