//go:build linux

package remediation

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// HostBinding captures locally derived, authoritative Linux host identity and
// execution-namespace scope. Plans and rollback bundles must match this local
// identity before any mutation is permitted.
type HostBinding struct {
	HostID         string `json:"host_id"`
	BootID         string `json:"boot_id"`
	MountNamespace string `json:"mount_namespace"`
	UserNamespace  string `json:"user_namespace"`
	PIDNamespace   string `json:"pid_namespace"`
	EffectiveUID   int    `json:"effective_uid"`
}

// ResolveLocalHostIdentity derives authoritative host identity directly from
// the local Linux kernel and /etc/machine-id without trusting user input or
// report metadata. Refuses to fall back to ephemeral boot IDs for machine identity.
func ResolveLocalHostIdentity() (HostBinding, error) {
	proc := linux.FS{Root: "/proc", Limit: 4096}
	sysRoot := linux.FS{Root: "/", Limit: 4096}

	machineRaw, err := sysRoot.Read("etc/machine-id")
	if err != nil {
		machineRaw, err = sysRoot.Read("var/lib/dbus/machine-id")
	}
	machineID := strings.TrimSpace(string(machineRaw))
	if err != nil {
		return HostBinding{}, fmt.Errorf("authoritative local machine identity (/etc/machine-id) unavailable; refusing privileged remediation: %w", err)
	}
	if len(machineID) < 16 {
		return HostBinding{}, fmt.Errorf("authoritative local machine identity (/etc/machine-id) too short; refusing privileged remediation")
	}

	bootRaw, err := proc.Read("sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(bootRaw)) == "" {
		return HostBinding{}, fmt.Errorf("local kernel boot_id unavailable; refusing privileged remediation")
	}

	self := strconv.Itoa(os.Getpid())
	mntNS, mErr := proc.Readlink(self + "/ns/mnt")
	userNS, uErr := proc.Readlink(self + "/ns/user")
	pidNS, pErr := proc.Readlink(self + "/ns/pid")
	if mErr != nil || uErr != nil || pErr != nil {
		return HostBinding{}, fmt.Errorf("local namespace identities unavailable (mnt=%v user=%v pid=%v); refusing privileged remediation", mErr, uErr, pErr)
	}

	return HostBinding{
		HostID:         domain.Hash("lasa.host/v1", machineID),
		BootID:         strings.TrimSpace(string(bootRaw)),
		MountNamespace: mntNS,
		UserNamespace:  userNS,
		PIDNamespace:   pidNS,
		EffectiveUID:   os.Geteuid(),
	}, nil
}
