//go:build linux

package logging

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseAuditStatusNetlink(t *testing.T) {
	// 1. Valid AUDIT_GET response frame (16-byte header + 32-byte audit_status)
	buf := make([]byte, 48)
	nativeEndian.PutUint32(buf[0:4], 48)
	nativeEndian.PutUint16(buf[4:6], auditGetMsgType)
	// payload offsets: 0=mask, 4=enabled(2=locked), 8=failure(1), 12=pid(123), 16=rate, 20=backlog_limit(8192), 24=lost(0), 28=backlog(4)
	nativeEndian.PutUint32(buf[16+4:16+8], 2)
	nativeEndian.PutUint32(buf[16+8:16+12], 1)
	nativeEndian.PutUint32(buf[16+12:16+16], 123)
	nativeEndian.PutUint32(buf[16+20:16+24], 8192)
	nativeEndian.PutUint32(buf[16+24:16+28], 0)
	nativeEndian.PutUint32(buf[16+28:16+32], 4)

	st := parseAuditStatusNetlink(buf)
	if !st.Observed || st.Enabled != 2 || st.BacklogLimit != 8192 || st.Lost != 0 || st.Backlog != 4 {
		t.Fatalf("unexpected parsed audit status: %+v", st)
	}

	// 2. NLMSG_ERROR with -EPERM sets PermissionDenied
	errBuf := make([]byte, 24)
	nativeEndian.PutUint32(errBuf[0:4], 24)
	nativeEndian.PutUint16(errBuf[4:6], unix.NLMSG_ERROR)
	negPerm := ^uint32(unix.EPERM) + 1
	nativeEndian.PutUint32(errBuf[16:20], negPerm)
	est := parseAuditStatusNetlink(errBuf)
	if !est.PermissionDenied || est.Observed {
		t.Fatalf("expected PermissionDenied on -EPERM, got %+v", est)
	}

	// 3. Truncated buffer never panics
	if bad := parseAuditStatusNetlink([]byte{1, 2, 3}); bad.Observed {
		t.Fatalf("expected unobserved on truncated buffer, got %+v", bad)
	}
}
