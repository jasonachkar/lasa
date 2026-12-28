package controlspec

import (
	"strings"
	"testing"
)

func TestEveryDefaultNamesAControlAndItsSource(t *testing.T) {
	known := map[string]bool{}
	for _, set := range [][]V4Item{LinuxV4, DarwinV4, WindowsV4} {
		for _, item := range set {
			known[item.ID] = true
		}
	}
	for id, d := range Defaults {
		if !known[id] || d.Value == "" || !strings.HasPrefix(d.Source, "https://") {
			t.Errorf("%s: %+v", id, d)
		}
	}
}
