//go:build linux

package hardening

import "testing"

func FuzzHardeningConfigParsers(f *testing.F) {
	f.Add("ForwardToSyslog=yes\n# comment\n[Journal]\nStorage=persistent\n")
	f.Add("PASS_MAX_DAYS 90\nENCRYPT_METHOD SHA512\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		_ = parseINIKeyVal(text)
		_ = parseWhitespaceKV(text)
	})
}
