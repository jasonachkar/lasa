//go:build linux

package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestSysDirectoriesReportWhetherTheyExposeAnything(t *testing.T) {
	sys := t.TempDir()
	for _, dir := range []string{"kernel/debug/usb", "kernel/tracing", "kernel/iommu_groups/0"} {
		if err := os.MkdirAll(filepath.Join(sys, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	batch := (V4Collector{Sys: linux.FS{Root: sys}, Root: linux.FS{Root: t.TempDir()}}).Collect(context.Background())
	got := map[string]domain.Observation{}
	for _, o := range batch.Observations {
		got[o.Key] = o
	}
	for key, want := range map[string]string{
		"lnx4.sys.kernel_debug":        "present",
		"lnx4.sys.kernel_tracing":      "absent",
		"lnx4.sys.kernel_iommu_groups": "present",
	} {
		if o := got[key]; o.State != domain.Observed || o.Value != want {
			t.Errorf("%s = %q (%s), want %q", key, o.Value, o.State, want)
		}
	}
}
