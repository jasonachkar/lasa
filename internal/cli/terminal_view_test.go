package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTerminalViewFlagsRejectInvalidCombinations(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "--min-severity", "bogus"},
		{"scan", "--min-severity", "high", "--verbose"},
		{"scan", "--format", "json", "--verbose"},
		{"report", "--input", "missing.json", "--format", "sarif", "--min-severity", "high"},
	} {
		var out, stderr bytes.Buffer
		cmd := New(&out, &stderr)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(context.Background())
		if err == nil {
			t.Fatalf("accepted %v", args)
		}
		WriteError(&stderr, err, false)
		if !strings.Contains(stderr.String(), "CONFIG_INVALID") {
			t.Fatalf("expected configuration error before collection or input: %s", stderr.String())
		}
	}
}
