//go:build linux

package ebpf

import "testing"

func TestProbeCapabilitiesReportsStructuredKernelMetadata(t *testing.T) {
	caps := ProbeCapabilities()
	if caps.KernelRelease == "" {
		t.Error("expected non-empty KernelRelease on Linux")
	}
	if len(caps.SupportedEventKinds) < 5 {
		t.Errorf("expected >= 5 supported runtime event kinds, got %v", caps.SupportedEventKinds)
	}
	if len(caps.RequiredPrivileges) == 0 {
		t.Error("expected explicit RequiredPrivileges documentation")
	}
	t.Logf("Linux kernel=%s btf=%v core=%v tracepoint=%v ringbuf=%v tracefs=%v limitations=%v",
		caps.KernelRelease, caps.BTFAvailable, caps.COREApplicable,
		caps.TracepointSupported, caps.RingBufSupported, caps.TracefsAvailable, caps.Limitations)
}
