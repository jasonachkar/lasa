//go:build !linux && !darwin && !windows

package discovery

import "context"

func platformCollect(_ context.Context, snap *Snapshot) {
	snap.Limitations = append(snap.Limitations, "passive neighbor discovery is not implemented on this platform")
}
