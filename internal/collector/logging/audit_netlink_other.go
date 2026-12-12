//go:build !linux

package logging

type KernelAuditStatus struct {
	Observed         bool
	PermissionDenied bool
	Enabled          uint32
	FailureMode      uint32
	PID              uint32
	RateLimit        uint32
	BacklogLimit     uint32
	Lost             uint32
	Backlog          uint32
}

func queryKernelAuditStatus() KernelAuditStatus {
	return KernelAuditStatus{}
}
