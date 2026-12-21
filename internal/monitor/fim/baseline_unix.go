//go:build unix

package fim

import (
	"os"
	"syscall"
)

func fillBaselineStat(info os.FileInfo, entry *BaselineEntry) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		entry.Mode = uint32(st.Mode) & 0o7777 // #nosec G115 -- POSIX permission and special mode bits
		entry.UID = st.Uid
		entry.GID = st.Gid
		entry.Inode = st.Ino
		entry.Device = uint64(st.Dev) // #nosec G115 -- device identifier
	}
}

func openRegularNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- baseline root file
}
