//go:build linux

package linux

import (
	"os"
	"strconv"
)

// ReadSelf reads a file of this process from a reader rooted at /proc.
// /proc/self is a symlink, which constrained readers refuse, so the numeric
// directory is read first; name alone serves offline fixtures.
func ReadSelf(proc Reader, name string) ([]byte, error) {
	raw, err := proc.Read(strconv.Itoa(os.Getpid()) + "/" + name)
	if err == nil {
		return raw, nil
	}
	if fixture, fixtureErr := proc.Read(name); fixtureErr == nil {
		return fixture, nil
	}
	return proc.Read("self/" + name)
}

// ReadMountTable reads the mount table from a reader rooted at /. On a live
// host /proc/mounts is a symlink, so this process's table is read by number.
func ReadMountTable(root Reader) ([]byte, error) {
	raw, err := root.Read("proc/" + strconv.Itoa(os.Getpid()) + "/mounts")
	if err == nil {
		return raw, nil
	}
	return root.Read("proc/mounts")
}
