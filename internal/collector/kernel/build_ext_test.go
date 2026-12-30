//go:build linux

package kernel

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"testing"
)

type fakeFS map[string][]byte

func (f fakeFS) Read(p string) ([]byte, error) {
	if b, ok := f[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f fakeFS) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (f fakeFS) Names(dir string, _ int) ([]string, bool, error) {
	var out []string
	prefix := dir + "/"
	for k := range f {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, k[len(prefix):])
		}
	}
	if len(out) == 0 {
		return nil, false, os.ErrNotExist
	}
	return out, false, nil
}

func TestKernelHardeningBuildConfigAndModules(t *testing.T) {
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("CONFIG_RANDOMIZE_BASE=y\nCONFIG_STRICT_KERNEL_RWX=y\nCONFIG_STRICT_MODULE_RWX=y\nCONFIG_STACKPROTECTOR_STRONG=y\nCONFIG_HARDENED_USERCOPY=y\n"))
	_ = gw.Close()

	proc := fakeFS{
		"sys/kernel/tainted": []byte("12288\n"), // bits 12+13
		"modules":            []byte("ext4 1024 1 - Live 0x0\nvendor_mod 4096 0 - Live 0x0 (OE)\n"),
		"config.gz":          gzBuf.Bytes(),
	}
	sys := fakeFS{
		"kernel/iommu_groups/0": []byte(""),
		"kernel/livepatch/lp0":  []byte(""),
	}
	c := Collector{Proc: proc, Sys: sys, Root: fakeFS{}, HostID: "h-krn"}
	b := c.Collect(context.Background())

	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	checks := map[string]string{
		"kernel.tainted_out_of_tree_module":  "1",
		"kernel.tainted_unsigned_module":     "1",
		"kernel.out_of_tree_modules_count":   "1",
		"kernel.unsigned_modules_count":      "1",
		"kernel.iommu_enabled":               "1",
		"kernel.livepatch_active":            "1",
		"kernel.build_config_observed":       "1",
		"kernel.build.kaslr":                 "1",
		"kernel.build.strict_kernel_rwx":     "1",
		"kernel.build.strict_module_rwx":     "1",
		"kernel.build.stackprotector_strong": "1",
		"kernel.build.hardened_usercopy":     "1",
	}
	for k, want := range checks {
		if got[k] != want {
			t.Errorf("key %s = %q, want %q", k, got[k], want)
		}
	}
}

func TestReadKernelBuildConfigRejectsOversizedGzip(t *testing.T) {
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), maxKernelConfigBytes+10))
	_ = gw.Close()

	c := Collector{
		Proc: fakeFS{
			"config.gz":            gzBuf.Bytes(),
			"sys/kernel/osrelease": []byte("6.8.0\n"),
		},
		Root: fakeFS{
			"boot/config-6.8.0": []byte("CONFIG_RANDOMIZE_BASE=y\n"),
		},
	}
	cfg, src := c.readKernelBuildConfig()
	if src != "/boot/config-6.8.0" || cfg != "CONFIG_RANDOMIZE_BASE=y\n" {
		t.Fatalf("expected fallback to /boot/config-6.8.0, got src=%q cfg=%q", src, cfg)
	}
}
