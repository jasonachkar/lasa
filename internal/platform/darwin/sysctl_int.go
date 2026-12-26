//go:build darwin

package darwin

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

func darwinSysctlInt64(name string) (int64, error) {
	if v, err := unix.SysctlUint32(name); err == nil {
		return int64(v), nil
	}
	raw, err := unix.SysctlRaw(name)
	if err != nil {
		return 0, err
	}
	v, ok := parseDarwinSysctlRaw(raw)
	if !ok {
		return 0, unix.EINVAL
	}
	return v, nil
}

func classifyDarwinSysctlError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, unix.ENOENT):
		return "enoent"
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return "eperm"
	default:
		return "unavailable"
	}
}

func parseDarwinSysctlRaw(raw []byte) (int64, bool) {
	switch len(raw) {
	case 1:
		return int64(raw[0]), true
	case 4:
		return int64(binary.LittleEndian.Uint32(raw)), true
	case 8:
		v := binary.LittleEndian.Uint64(raw)
		if v > uint64(^uint64(0)>>1) {
			return 0, false
		}
		return int64(v), true
	default:
		return 0, false
	}
}
