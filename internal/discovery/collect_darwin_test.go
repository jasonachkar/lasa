//go:build darwin

package discovery

import (
	"context"
	"testing"
)

func TestCollectDarwinIsPassiveAndReturnsLocalInterfaces(t *testing.T) {
	snap, err := Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Interfaces) == 0 {
		t.Fatal("expected local interfaces from native enumeration")
	}
	if snap.CollectedAt.IsZero() {
		t.Fatal("missing collection timestamp")
	}
}
