package update

import (
	"context"
	"strings"
	"testing"
)

func TestStripAPKPackageNameStrictRevision(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"lasa-0.13.0-r0", "lasa"},
		{"lasa-0.13.0-r12", "lasa"},
		{"lasa-cli-1.2.3-r1", "lasa-cli"},
		{"lasa-0.13.0-rc1", "lasa-0.13.0-rc1"},
		{"lasa-0.13.0-r", "lasa-0.13.0-r"},
		{"lasa-0.13.0-release", "lasa-0.13.0-release"},
		{"lasa", "lasa"},
	}
	for _, tc := range cases {
		if got := stripAPKPackageName(tc.in); got != tc.want {
			t.Errorf("stripAPKPackageName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHomebrewRejectsUnsafeFormulaAndNonZeroExit(t *testing.T) {
	u := homebrewUpdater{
		env: Env{
			EUID: 1000,
			Runner: &fakeRunner{
				paths: map[string]string{"brew": "/opt/homebrew/bin/brew"},
				responses: map[string]CommandResult{
					"brew info --json=v2 jasonachkar/lasa/lasa": {Stderr: "boom", ExitCode: 1},
				},
			},
		},
	}

	for _, bad := range []string{"--HEAD", "-v", "tap/pkg --cask", "tap/pkg\nfoo", "tap/../pkg", "tap//pkg"} {
		res, err := u.Check(context.Background(), Installation{Version: "0.13.0", HomebrewFormula: bad}, CheckOptions{})
		if err != nil {
			t.Fatalf("Check(%q) unexpected error: %v", bad, err)
		}
		if res.Status != StatusError || !strings.Contains(res.Detail, "invalid Homebrew formula") {
			t.Fatalf("Check(%q) = (%s, %q), want StatusError invalid Homebrew formula", bad, res.Status, res.Detail)
		}
		if err := u.Apply(context.Background(), Installation{Version: "0.13.0", HomebrewFormula: bad}, res); err == nil || !strings.Contains(err.Error(), "invalid Homebrew formula") {
			t.Fatalf("Apply(%q) = %v, want invalid Homebrew formula error", bad, err)
		}
	}

	// Non-zero exit code without Go error must still be treated as failure.
	res, err := u.Check(context.Background(), Installation{Version: "0.13.0", HomebrewFormula: "jasonachkar/lasa/lasa"}, CheckOptions{})
	if err != nil {
		t.Fatalf("Check valid formula unexpected error: %v", err)
	}
	if res.Status != StatusError {
		t.Fatalf("Check with ExitCode=1 got status %s (%q), want StatusError", res.Status, res.Detail)
	}
}
