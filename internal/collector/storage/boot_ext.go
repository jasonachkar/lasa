//go:build linux

package storage

import (
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// collectStorageAndHardwareExtensions gathers deeper storage topology and
// boot/firmware/hardware security metadata without ever reading private keys
// or cryptographic secrets:
//   - Swap encryption status (/proc/swaps vs /sys/block/*/dm/uuid)
//   - Device-mapper topology (LUKS/dm-crypt, LVM, dm-verity, dm-integrity)
//   - IMA / EVM kernel integrity state (/sys/kernel/security/ima, evm)
//   - UEFI SetupMode, systemd-boot editor lock, initramfs permissions
//   - TPM 2.0 device & measured-boot log availability
//   - USB / Thunderbolt DMA authorization policies
func (c Collector) collectStorageAndHardwareExtensions(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "storage", st, at))
	}

	// 1. Device-mapper topology (/sys/block/*/dm/uuid)
	hasLUKS := false
	hasVerity := false
	hasDMIntegrity := false
	hasLVM := false
	encryptedDevs := map[string]bool{}
	if names, _, err := c.Root.Names("sys/block", 128); err == nil {
		for _, dev := range names {
			if raw, rerr := c.Root.Read("sys/block/" + dev + "/dm/uuid"); rerr == nil {
				u := strings.ToUpper(strings.TrimSpace(string(raw)))
				switch {
				case strings.HasPrefix(u, "CRYPT-"):
					hasLUKS = true
					encryptedDevs["/dev/"+dev] = true
					if nm, nerr := c.Root.Read("sys/block/" + dev + "/dm/name"); nerr == nil {
						encryptedDevs["/dev/mapper/"+strings.TrimSpace(string(nm))] = true
					}
				case strings.HasPrefix(u, "VERITY-"):
					hasVerity = true
				case strings.HasPrefix(u, "INTEGRITY-"):
					hasDMIntegrity = true
				case strings.HasPrefix(u, "LVM-"):
					hasLVM = true
				}
			}
		}
		fact("storage.dm_crypt_active", bool01(hasLUKS), "/sys/block", domain.Observed)
		fact("storage.dm_verity_active", bool01(hasVerity), "/sys/block", domain.Observed)
		fact("storage.dm_integrity_active", bool01(hasDMIntegrity), "/sys/block", domain.Observed)
		fact("storage.lvm_active", bool01(hasLVM), "/sys/block", domain.Observed)
	}

	// 2. Active swap & unencrypted swap detection (/proc/swaps)
	if raw, err := c.Root.Read("proc/swaps"); err == nil {
		swapCount := 0
		unencryptedSwap := 0
		for i, line := range strings.Split(string(raw), "\n") {
			if i == 0 {
				continue // header
			}
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			swapCount++
			dev := fields[0]
			if !encryptedDevs[dev] && !strings.Contains(strings.ToLower(dev), "crypt") && !strings.HasPrefix(dev, "/dev/zram") {
				unencryptedSwap++
			}
		}
		fact("storage.swap_active_count", strconv.Itoa(swapCount), "/proc/swaps", domain.Observed)
		fact("storage.swap_unencrypted_count", strconv.Itoa(unencryptedSwap), "/proc/swaps", domain.Observed)
	}

	// 3. IMA / EVM kernel integrity state
	if _, err := c.Root.Read("sys/kernel/security/ima/runtime_measurements_count"); err == nil {
		fact("storage.ima_active", "1", "/sys/kernel/security/ima", domain.Observed)
	}
	if raw, err := c.Root.Read("sys/kernel/security/evm"); err == nil {
		val := strings.TrimSpace(string(raw))
		fact("storage.evm_mode", val, "/sys/kernel/security/evm", domain.Observed)
	}

	// 4. UEFI SetupMode, systemd-boot editor lock, initramfs permissions
	if names, _, err := c.Root.Names("sys/firmware/efi/efivars", 128); err == nil {
		for _, n := range names {
			if strings.HasPrefix(n, "SetupMode-") {
				if raw, rerr := c.Root.Read("sys/firmware/efi/efivars/" + n); rerr == nil && len(raw) >= 5 {
					fact("boot.uefi_setup_mode", bool01(raw[4] == 1), "/sys/firmware/efi/efivars/"+n, domain.Observed)
				}
				break
			}
		}
	}
	for _, loader := range []string{"boot/efi/loader/loader.conf", "efi/loader/loader.conf", "boot/loader/loader.conf"} {
		if raw, err := c.Root.Read(loader); err == nil {
			fact("boot.systemd_boot_editor_disabled", bool01(parseSystemdBootEditorDisabled(string(raw))), "/"+loader, domain.Observed)
			break
		}
	}
	if names, _, err := c.Root.Names("boot", 64); err == nil {
		worldReadableInitrd := 0
		for _, n := range names {
			if strings.HasPrefix(n, "initrd") || strings.HasPrefix(n, "initramfs") {
				if fi, serr := c.stat("boot/" + n); serr == nil && fi.Mode().Perm()&0o004 != 0 {
					worldReadableInitrd++
				}
			}
		}
		fact("boot.initramfs_world_readable_count", strconv.Itoa(worldReadableInitrd), "/boot", domain.Observed)
	}

	// 5. TPM 2.0 & measured boot log availability
	tpmPresent := false
	if _, err := c.stat("sys/class/tpm/tpm0"); err == nil {
		tpmPresent = true
	} else if _, err := c.Root.Read("sys/class/tpm/tpm0/tpm_version_major"); err == nil {
		tpmPresent = true
	}
	fact("boot.tpm_present", bool01(tpmPresent), "/sys/class/tpm/tpm0", domain.Observed)
	if tpmPresent {
		_, logErr := c.stat("sys/kernel/security/tpm0/binary_bios_measurements")
		switch {
		case logErr == nil:
			fact("boot.tpm_eventlog_present", "1", "/sys/kernel/security/tpm0/binary_bios_measurements", domain.Observed)
		case errors.Is(logErr, os.ErrNotExist):
			fact("boot.tpm_eventlog_present", "0", "/sys/kernel/security/tpm0/binary_bios_measurements", domain.Observed)
		default:
			o := domain.Fact(c.HostID, "boot.tpm_eventlog_present", "unknown", "/sys/kernel/security/tpm0/binary_bios_measurements", "storage", domain.Unknown, at)
			if errors.Is(logErr, os.ErrPermission) {
				o.ErrorCode = "PERMISSION_DENIED"
			}
			b.Observations = append(b.Observations, o)
		}
	}

	// 6. Thunderbolt DMA security mode & USB authorized_default
	if names, _, err := c.Root.Names("sys/bus/thunderbolt/devices", 32); err == nil && len(names) > 0 {
		sort.Strings(names)
		for _, n := range names {
			if raw, rerr := c.Root.Read("sys/bus/thunderbolt/devices/" + n + "/security"); rerr == nil {
				fact("hw.thunderbolt_security_mode", strings.TrimSpace(string(raw)), "/sys/bus/thunderbolt/devices/"+n+"/security", domain.Observed)
				break
			}
		}
	}
	if names, _, err := c.Root.Names("sys/bus/usb/devices", 64); err == nil {
		unrestrictedUSB := 0
		checkedUSB := 0
		for _, n := range names {
			if raw, rerr := c.Root.Read("sys/bus/usb/devices/" + n + "/authorized_default"); rerr == nil {
				checkedUSB++
				if strings.TrimSpace(string(raw)) == "1" {
					unrestrictedUSB++
				}
			}
		}
		if checkedUSB > 0 {
			fact("hw.usb_auto_authorize_buses", strconv.Itoa(unrestrictedUSB), "/sys/bus/usb/devices", domain.Observed)
		}
	}
}

func parseSystemdBootEditorDisabled(text string) bool {
	editorDisabled := false
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		} else if idx := strings.Index(line, "\t#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) >= 2 && fields[0] == "editor" {
			switch fields[1] {
			case "no", "0", "false":
				editorDisabled = true
			case "yes", "1", "true":
				editorDisabled = false
			}
		}
	}
	return editorDisabled
}
