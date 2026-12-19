//go:build unix

package cli

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func terminalWidth(stdout io.Writer) (int, bool) {
	file, ok := stdout.(*os.File)
	if !ok {
		return 0, false
	}
	size, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, false
	}
	return int(size.Col), true
}
