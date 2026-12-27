//go:build darwin

package darwin

import "testing"

// /etc, /tmp and /var are symlinks into /private on macOS. A collector asks for
// the short names, so the live reader has to list the directory they stand for.
func TestLiveHostListsSystemAliasDirectories(t *testing.T) {
	h, err := NewLiveHost()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/tmp", "/etc", "/etc/pam.d", "/etc/ssh"} {
		if _, _, err := h.ReadDir(p, DefaultMaxDirEntries); err != nil {
			t.Errorf("ReadDir(%q): %v", p, err)
		}
	}
}
