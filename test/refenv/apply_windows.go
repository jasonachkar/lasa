package main

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"

	"golang.org/x/sys/windows/registry"

	"github.com/jasonachkar/lasa/internal/controlspec"
)

// restoreState records what apply overwrote. It is a fixed path in the job's
// working directory.
const restoreState = "refenv-restore.json"

type saved struct {
	ID      string
	Existed bool
	Type    uint32
	Number  uint32
	Text    string
}

func apply() (int, []string) {
	applied := 0
	var failed []string
	var previous []saved
	for _, it := range controlspec.WindowsV4 {
		hive := registry.LOCAL_MACHINE
		if it.Root == "HKCU" {
			hive = registry.CURRENT_USER
		}
		key, _, err := registry.CreateKey(hive, it.Path, registry.SET_VALUE|registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err == nil {
			value := compliant(it)
			before := saved{ID: it.ID}
			if n, typ, gerr := key.GetIntegerValue(it.Target); gerr == nil && typ == registry.DWORD && n <= math.MaxUint32 {
				before.Existed, before.Type, before.Number = true, typ, uint32(n)
			} else if s, styp, serr := key.GetStringValue(it.Target); serr == nil {
				before.Existed, before.Type, before.Text = true, styp, s
			}
			previous = append(previous, before)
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
	data, err := json.Marshal(previous)
	if err == nil {
		err = os.WriteFile(restoreState, data, 0o600)
	}
	if err != nil {
		failed = append(failed, "restore state: "+err.Error())
	}
	return applied, failed
}

// restore puts back every value apply overwrote. The hardened policy would
// otherwise cut the CI runner off before it can report the job.
func restore() (int, []string) {
	data, err := os.ReadFile(restoreState)
	if err != nil {
		return 0, []string{err.Error()}
	}
	var previous []saved
	if err := json.Unmarshal(data, &previous); err != nil {
		return 0, []string{err.Error()}
	}
	items := map[string]controlspec.V4Item{}
	for _, it := range controlspec.WindowsV4 {
		items[it.ID] = it
	}
	restored := 0
	var failed []string
	// Newest first, so a value written by two controls ends at its original.
	for i := len(previous) - 1; i >= 0; i-- {
		before := previous[i]
		it := items[before.ID]
		hive := registry.LOCAL_MACHINE
		if it.Root == "HKCU" {
			hive = registry.CURRENT_USER
		}
		key, err := registry.OpenKey(hive, it.Path, registry.SET_VALUE|registry.WOW64_64KEY)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err == nil {
			switch {
			case !before.Existed:
				if err = key.DeleteValue(it.Target); errors.Is(err, registry.ErrNotExist) {
					err = nil
				}
			case before.Type == registry.DWORD:
				err = key.SetDWordValue(it.Target, before.Number)
			default:
				err = key.SetStringValue(it.Target, before.Text)
			}
			_ = key.Close()
		}
		if err != nil {
			failed = append(failed, before.ID+": "+err.Error())
			continue
		}
		restored++
	}
	return restored, failed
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
