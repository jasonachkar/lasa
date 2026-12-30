package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestActionableErrno(t *testing.T) {
	d := New("process", "read", "42/status", fmt.Errorf("wrapped: %w", syscall.EACCES))
	if d.Code != "PERMISSION_DENIED" || d.Errno != int(syscall.EACCES) || d.Target != "42/status" || d.Remediation == "" || d.Impact == "" || strings.Contains(d.Remediation, "CAP_SYS_ADMIN") {
		t.Fatalf("%+v", d)
	}
	if d := New("scan", "collect", "host", context.DeadlineExceeded); d.Code != "SCAN_CANCELLED" {
		t.Fatal(d)
	}
}

func TestDiagnosticClassificationsAndHelpers(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode string
	}{
		{"canceled", context.Canceled, "SCAN_CANCELLED"},
		{"deadline", context.DeadlineExceeded, "SCAN_CANCELLED"},
		{"permission", os.ErrPermission, "PERMISSION_DENIED"},
		{"not_exist", os.ErrNotExist, "NOT_FOUND"},
		{"eloop", syscall.ELOOP, "UNSAFE_PATH"},
		{"exdev", syscall.EXDEV, "UNSAFE_PATH"},
		{"generic", errors.New("boom"), "COLLECTION_FAILED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := New("comp", "op", "tgt", tc.err)
			if d.Code != tc.wantCode || !d.Recoverable || d.Cause == "" || d.Impact == "" || d.Remediation == "" {
				t.Fatalf("unexpected diagnostic: %+v", d)
			}
		})
	}

	for _, code := range []string{CodeNotPresent, CodeSymlinkNotFollowed, CodeNotSupported} {
		if !IsExpected(code) {
			t.Errorf("expected %q to satisfy IsExpected", code)
		}
	}
	for _, code := range []string{"PERMISSION_DENIED", "COLLECTION_FAILED", ""} {
		if IsExpected(code) {
			t.Errorf("did not expect %q to satisfy IsExpected", code)
		}
	}

	exp := Expected(CodeNotPresent, "sysctl", "read", "kern.foo", "absent", "not applicable", "no action needed")
	if exp.Code != CodeNotPresent || exp.Component != "sysctl" || exp.Operation != "read" || exp.Target != "kern.foo" || !exp.Recoverable {
		t.Fatalf("unexpected Expected diagnostic: %+v", exp)
	}

	lim := Limit("filesystem", "/var")
	if lim.Code != "RESOURCE_LIMIT" || lim.Component != "filesystem" || lim.Operation != "enumerate" || lim.Target != "/var" || !lim.Recoverable {
		t.Fatalf("unexpected Limit diagnostic: %+v", lim)
	}
}
