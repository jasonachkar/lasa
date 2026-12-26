//go:build linux

package logging

import "testing"

func FuzzLoggingConfigParser(f *testing.F) {
	f.Add("Storage=persistent\nForwardToSyslog=no\n")
	f.Add("[journal]\nmax_level_store = info\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		_ = parseKeyVal(text)
	})
}
