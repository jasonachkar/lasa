//go:build darwin

package darwin

import "testing"

// Kernel builds and filesystem device numbers can be shared by unrelated Macs.
func TestNativeIdentityBindsHostUUID(t *testing.T) {
	a, err := NewLiveHost()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLiveHost()
	if err != nil {
		t.Fatal(err)
	}
	if a.HostID() == "" || a.HostID() != b.HostID() {
		t.Fatal("machine identity unstable")
	}
	if a.HostID() == HashHostID("darwin-fallback") {
		t.Fatal("constant fallback is not a stable identity")
	}
	if !a.StableIdentity() {
		t.Skip("OS restricted gethostuuid, reassessment must fail closed")
	}
	uuid, err := hostUUID()
	if err != nil || a.HostID() != HashHostID("hostuuid/v2", string(uuid[:])) {
		t.Fatal("host ID did not use the native local machine identifier")
	}
}
