//go:build !linux

package remediation

import "fmt"

// HostBinding captures locally derived host identity and execution-namespace scope.
type HostBinding struct {
	HostID         string `json:"host_id"`
	BootID         string `json:"boot_id"`
	MountNamespace string `json:"mount_namespace"`
	UserNamespace  string `json:"user_namespace"`
	PIDNamespace   string `json:"pid_namespace"`
	EffectiveUID   int    `json:"effective_uid"`
}

// ResolveLocalHostIdentity returns HOST_UNSUPPORTED on non-Linux hosts.
func ResolveLocalHostIdentity() (HostBinding, error) {
	return HostBinding{}, fmt.Errorf("HOST_UNSUPPORTED: native Linux host identity verification requires Linux")
}
