//go:build linux

package workloads

import "testing"

func TestParseRedisDirectivesEmptyDisabledAndLastWins(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  bool
	}{
		{name: "absent", lines: []string{"bind 127.0.0.1"}, want: false},
		{name: "commented", lines: []string{"# requirepass supersecret"}, want: false},
		{name: "empty", lines: []string{"requirepass"}, want: false},
		{name: "quoted empty", lines: []string{`requirepass ""`}, want: false},
		{name: "later empty overrides", lines: []string{"requirepass supersecret", `requirepass ""`}, want: false},
		{name: "configured", lines: []string{"requirepass supersecret"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dirs, hasPass := ParseRedisDirectives(tc.lines)
			if hasPass != tc.want {
				t.Fatalf("hasRequirePass=%v want %v", hasPass, tc.want)
			}
			if len(dirs["requirepass"]) != 0 {
				t.Fatal("parser retained requirepass value")
			}
		})
	}
}
