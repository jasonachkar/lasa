//go:build windows

package cli

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func terminalWidth(stdout io.Writer) (int, bool) {
	file, ok := stdout.(*os.File)
	if !ok {
		return 0, false
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(file.Fd()), &info); err != nil {
		return 0, false
	}
	width := int(info.Window.Right-info.Window.Left) + 1
	if width <= 0 {
		width = int(info.Size.X)
	}
	if width <= 0 {
		return 0, false
	}
	return width, true
}
