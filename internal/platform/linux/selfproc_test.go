//go:build linux

package linux

import (
	"strings"
	"testing"
)

func TestMountTableReadsOnALiveHost(t *testing.T) {
	for name, read := range map[string]func() ([]byte, error){
		"root": func() ([]byte, error) { return ReadMountTable(FS{Root: "/"}) },
		"proc": func() ([]byte, error) { return ReadSelf(FS{Root: "/proc"}, "mounts") },
	} {
		raw, err := read()
		if err != nil || !strings.Contains(string(raw), " / ") {
			t.Errorf("%s: %q, %v", name, raw, err)
		}
	}
}
