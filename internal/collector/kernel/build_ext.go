//go:build linux

package kernel

import (
	"bytes"
	"compress/gzip"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const maxKernelConfigBytes = 2 << 20 // 2 MiB decompressed cap

// collectHardeningExtensions gathers deeper kernel security posture:
// taint bitmask, loaded/out-of-tree modules, livepatch status, IOMMU groups,
// and bounded build-time kernel hardening config flags (/proc/config.gz or /boot/config-*).
func (c Collector) collectHardeningExtensions(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "kernel", st, at))
	}

	// 1. Kernel taint bitmask (/proc/sys/kernel/tainted)
	// Bit 0 (1): proprietary module; Bit 12 (4096): out-of-tree module; Bit 13 (8192): unsigned module
	if c.Proc != nil {
		if raw, err := c.Proc.Read("sys/kernel/tainted"); err == nil {
			val := strings.TrimSpace(string(raw))
			if mask, perr := strconv.ParseUint(val, 10, 64); perr == nil {
				src := linux.Source(c.Proc, "sys/kernel/tainted")
				fact("kernel.tainted", val, src, domain.Observed)
				fact("kernel.tainted_proprietary_module", bool01(mask&(1<<0) != 0), src, domain.Observed)
				fact("kernel.tainted_out_of_tree_module", bool01(mask&(1<<12) != 0), src, domain.Observed)
				fact("kernel.tainted_unsigned_module", bool01(mask&(1<<13) != 0), src, domain.Observed)
			}
		}

		// 2. Loaded kernel modules & out-of-tree (O) / unsigned (E) flags from /proc/modules
		if raw, err := c.Proc.Read("modules"); err == nil {
			total := 0
			outOfTree := 0
			unsigned := 0
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 3 {
					continue
				}
				total++
				for _, f := range fields[3:] {
					if strings.HasPrefix(f, "(") && strings.HasSuffix(f, ")") {
						if strings.Contains(f, "O") {
							outOfTree++
						}
						if strings.Contains(f, "E") {
							unsigned++
						}
					}
				}
			}
			src := linux.Source(c.Proc, "modules")
			fact("kernel.loaded_modules_count", strconv.Itoa(total), src, domain.Observed)
			fact("kernel.out_of_tree_modules_count", strconv.Itoa(outOfTree), src, domain.Observed)
			fact("kernel.unsigned_modules_count", strconv.Itoa(unsigned), src, domain.Observed)
		}
	}

	// 3. Livepatch, IOMMU groups, and CPU vulnerability mitigations (/sys/devices/system/cpu/vulnerabilities)
	if c.Sys != nil {
		if names, _, err := c.Sys.Names("kernel/livepatch", 32); err == nil {
			fact("kernel.livepatch_active", bool01(len(names) > 0), linux.Source(c.Sys, "kernel/livepatch"), domain.Observed)
		}
		if names, _, err := c.Sys.Names("kernel/iommu_groups", 64); err == nil {
			fact("kernel.iommu_enabled", bool01(len(names) > 0), linux.Source(c.Sys, "kernel/iommu_groups"), domain.Observed)
		}
		if vulnNames, _, err := c.Sys.Names("devices/system/cpu/vulnerabilities", 64); err == nil && len(vulnNames) > 0 {
			sort.Strings(vulnNames)
			unmitigated := []string{}
			for _, vn := range vulnNames {
				if raw, rerr := c.Sys.Read("devices/system/cpu/vulnerabilities/" + vn); rerr == nil {
					txt := strings.ToLower(strings.TrimSpace(string(raw)))
					if strings.HasPrefix(txt, "vulnerable") {
						unmitigated = append(unmitigated, vn)
					}
				}
			}
			src := linux.Source(c.Sys, "devices/system/cpu/vulnerabilities")
			fact("kernel.cpu_vulns_checked_count", strconv.Itoa(len(vulnNames)), src, domain.Observed)
			fact("kernel.cpu_vulns_unmitigated_count", strconv.Itoa(len(unmitigated)), src, domain.Observed)
			if len(unmitigated) > 0 {
				fact("kernel.cpu_vulns_unmitigated_detail", strings.Join(unmitigated, ","), src, domain.Observed)
			}
		}
	}

	// 4. Build-time kernel hardening config (/proc/config.gz or /boot/config-<release>)
	cfgText, cfgSrc := c.readKernelBuildConfig()
	if cfgText != "" {
		flags := parseKernelConfigFlags(cfgText)
		fact("kernel.build_config_observed", "1", cfgSrc, domain.Observed)
		checkFlag := func(obsKey string, configKeys ...string) {
			enabled := false
			for _, k := range configKeys {
				if flags[k] == "y" {
					enabled = true
					break
				}
			}
			fact(obsKey, bool01(enabled), cfgSrc, domain.Observed)
		}
		checkFlag("kernel.build.kaslr", "CONFIG_RANDOMIZE_BASE")
		checkFlag("kernel.build.strict_kernel_rwx", "CONFIG_STRICT_KERNEL_RWX")
		checkFlag("kernel.build.strict_module_rwx", "CONFIG_STRICT_MODULE_RWX")
		checkFlag("kernel.build.stackprotector_strong", "CONFIG_STACKPROTECTOR_STRONG", "CONFIG_CC_STACKPROTECTOR_STRONG")
		checkFlag("kernel.build.hardened_usercopy", "CONFIG_HARDENED_USERCOPY")
		checkFlag("kernel.build.init_on_alloc", "CONFIG_INIT_ON_ALLOC_DEFAULT_ON")
		checkFlag("kernel.build.init_on_free", "CONFIG_INIT_ON_FREE_DEFAULT_ON")
		checkFlag("kernel.build.slab_freelist_hardened", "CONFIG_SLAB_FREELIST_HARDENED")
		checkFlag("kernel.build.module_sig_force", "CONFIG_MODULE_SIG_FORCE")
		checkFlag("kernel.build.cfi_or_ibt", "CONFIG_CFI_CLANG", "CONFIG_X86_KERNEL_IBT", "CONFIG_ARM64_BTI_KERNEL")
		checkFlag("kernel.build.page_table_isolation", "CONFIG_PAGE_TABLE_ISOLATION", "CONFIG_MITIGATION_PAGE_TABLE_ISOLATION", "CONFIG_UNMAP_KERNEL_AT_EL0")
	}
}

func (c Collector) readKernelBuildConfig() (string, string) {
	// Try /proc/config.gz first (strictly bounded decompression; reject truncated/oversized payloads)
	if c.Proc != nil {
		if raw, err := c.Proc.Read("config.gz"); err == nil && len(raw) > 2 {
			if gz, gerr := gzip.NewReader(bytes.NewReader(raw)); gerr == nil {
				data, rerr := io.ReadAll(io.LimitReader(gz, maxKernelConfigBytes+1))
				_ = gz.Close()
				if rerr == nil && len(data) > 0 && len(data) <= maxKernelConfigBytes {
					return string(data), linux.Source(c.Proc, "config.gz")
				}
			}
		}
	}
	// Fallback: /boot/config-<running-kernel-release>
	if c.Root != nil && c.Proc != nil {
		if relRaw, err := c.Proc.Read("sys/kernel/osrelease"); err == nil {
			rel := strings.TrimSpace(string(relRaw))
			if rel != "" && !strings.Contains(rel, "/") && !strings.Contains(rel, "..") {
				cand := "boot/config-" + rel
				if raw, rerr := c.Root.Read(cand); rerr == nil && len(raw) > 0 {
					return string(raw), "/" + cand
				}
			}
		}
		// Fallback: sorted newest /boot/config-*
		if names, _, err := c.Root.Names("boot", 32); err == nil {
			sort.Strings(names)
			for i := len(names) - 1; i >= 0; i-- {
				if strings.HasPrefix(names[i], "config-") {
					cand := "boot/" + names[i]
					if raw, rerr := c.Root.Read(cand); rerr == nil && len(raw) > 0 {
						return string(raw), "/" + cand
					}
				}
			}
		}
	}
	return "", ""
}

func parseKernelConfigFlags(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
