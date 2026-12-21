package cli

import (
	"bytes"
	"testing"
)

func TestTerminalAppearanceThemeAndColumns(t *testing.T) {
	var buf bytes.Buffer

	t.Setenv("LASA_THEME", "light")
	t.Setenv("COLORFGBG", "15;0")
	t.Setenv("COLUMNS", "132")
	opts := terminalAppearance(&buf, "always")
	if !opts.LightBackground {
		t.Fatal("expected LASA_THEME=light to force LightBackground=true")
	}
	if opts.Width != 132 {
		t.Fatalf("expected COLUMNS=132 width fallback, got %d", opts.Width)
	}

	t.Setenv("LASA_THEME", "dark")
	t.Setenv("COLORFGBG", "0;15")
	opts = terminalAppearance(&buf, "always")
	if opts.LightBackground {
		t.Fatal("expected LASA_THEME=dark to override COLORFGBG=0;15")
	}

	t.Setenv("LASA_THEME", "")
	t.Setenv("COLORFGBG", "0;15")
	opts = terminalAppearance(&buf, "always")
	if !opts.LightBackground {
		t.Fatal("expected COLORFGBG=0;15 to set LightBackground=true")
	}
}
