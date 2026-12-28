package main

import (
	"strconv"

	"golang.org/x/sys/windows/registry"

	"github.com/jasonachkar/lasa/internal/controlspec"
)

func apply() (int, []string) {
	applied := 0
	var failed []string
	for _, it := range controlspec.WindowsV4 {
		hive := registry.LOCAL_MACHINE
		if it.Root == "HKCU" {
			hive = registry.CURRENT_USER
		}
		key, _, err := registry.CreateKey(hive, it.Path, registry.SET_VALUE|registry.WOW64_64KEY)
		if err == nil {
			value := compliant(it)
			switch it.SourceKind {
			case controlspec.WinRegDWORD:
				n, perr := strconv.ParseUint(boolDigit(value), 10, 32)
				if perr != nil {
					err = perr
				} else {
					err = key.SetDWordValue(it.Target, uint32(n))
				}
			default:
				err = key.SetStringValue(it.Target, value)
			}
			_ = key.Close()
		}
		if err != nil {
			failed = append(failed, it.ID+": "+err.Error())
			continue
		}
		applied++
	}
	return applied, failed
}

func boolDigit(v string) string {
	switch v {
	case "true":
		return "1"
	case "false":
		return "0"
	}
	return v
}
