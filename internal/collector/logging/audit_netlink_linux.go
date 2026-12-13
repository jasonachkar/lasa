//go:build linux

package logging

import (
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	auditGetMsgType = 1000 // AUDIT_GET (strictly read-only kernel audit status query)
)

// KernelAuditStatus holds read-only fields from Linux struct audit_status
// returned by NETLINK_AUDIT AUDIT_GET.
type KernelAuditStatus struct {
	Observed         bool
	PermissionDenied bool
	Enabled          uint32 // 0=disabled, 1=enabled, 2=locked/immutable
	FailureMode      uint32 // 0=silent, 1=printk, 2=panic
	PID              uint32
	RateLimit        uint32
	BacklogLimit     uint32
	Lost             uint32
	Backlog          uint32
}

// queryKernelAuditStatus sends a single read-only AUDIT_GET message over
// NETLINK_AUDIT and parses struct audit_status. Never sends AUDIT_SET or any
// mutating message.
func queryKernelAuditStatus() KernelAuditStatus {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_AUDIT)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return KernelAuditStatus{PermissionDenied: true}
		}
		return KernelAuditStatus{}
	}
	defer func() { _ = unix.Close(fd) }()

	tv := unix.Timeval{Sec: 1, Usec: 0}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return KernelAuditStatus{}
	}

	// Build 16-byte nlmsghdr for AUDIT_GET (no payload, read-only)
	var req [16]byte
	nativeEndian.PutUint32(req[0:4], 16)
	nativeEndian.PutUint16(req[4:6], auditGetMsgType)
	nativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST)
	nativeEndian.PutUint32(req[8:12], 1)
	nativeEndian.PutUint32(req[12:16], 0)

	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return KernelAuditStatus{PermissionDenied: true}
		}
		return KernelAuditStatus{}
	}

	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil || n < 16 {
		return KernelAuditStatus{}
	}
	return parseAuditStatusNetlink(buf[:n])
}

func parseAuditStatusNetlink(frame []byte) KernelAuditStatus {
	if len(frame) < 16 {
		return KernelAuditStatus{}
	}
	msgLen := int(nativeEndian.Uint32(frame[0:4]))
	msgType := nativeEndian.Uint16(frame[4:6])
	if msgLen > len(frame) || msgLen < 16 {
		return KernelAuditStatus{}
	}
	if msgType == unix.NLMSG_ERROR && msgLen >= 20 {
		rawErr := nativeEndian.Uint32(frame[16:20])
		negEPERM := ^uint32(syscall.EPERM) + 1
		negEACCES := ^uint32(syscall.EACCES) + 1
		if rawErr == negEPERM || rawErr == negEACCES {
			return KernelAuditStatus{PermissionDenied: true}
		}
		return KernelAuditStatus{}
	}
	if msgType != auditGetMsgType || msgLen < 16+32 {
		return KernelAuditStatus{}
	}
	payload := frame[16:msgLen]
	// struct audit_status layout (all uint32, 32+ bytes):
	// 0: mask, 4: enabled, 8: failure, 12: pid, 16: rate_limit, 20: backlog_limit, 24: lost, 28: backlog
	return KernelAuditStatus{
		Observed:     true,
		Enabled:      nativeEndian.Uint32(payload[4:8]),
		FailureMode:  nativeEndian.Uint32(payload[8:12]),
		PID:          nativeEndian.Uint32(payload[12:16]),
		RateLimit:    nativeEndian.Uint32(payload[16:20]),
		BacklogLimit: nativeEndian.Uint32(payload[20:24]),
		Lost:         nativeEndian.Uint32(payload[24:28]),
		Backlog:      nativeEndian.Uint32(payload[28:32]),
	}
}

var nativeEndian binary.ByteOrder = detectNativeEndian()

func detectNativeEndian() binary.ByteOrder {
	var i uint16 = 1
	b := (*[2]byte)(unsafe.Pointer(&i))
	if b[0] == 1 {
		return binary.LittleEndian
	}
	return binary.BigEndian
}
