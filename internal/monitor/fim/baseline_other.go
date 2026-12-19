//go:build !unix && !windows

package fim

import (
	"fmt"
	"os"
)

func fillBaselineStat(_ os.FileInfo, _ *BaselineEntry) {}

func openRegularNoFollow(p string) (*os.File, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink not followed")
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	return os.Open(p) // #nosec G304 -- baseline root file
}
