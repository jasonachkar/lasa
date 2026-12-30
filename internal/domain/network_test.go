package domain

import "testing"

func TestIsLoopbackAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"::1", true},
		{"[::1]", true},
		{"::1%lo0", true},
		{"::ffff:127.0.0.1", true},
		{"0.0.0.0", false},
		{"fe80::1%eth0", false},
		{"127.evil.example.com", false},
		{"127.0.0.999", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsLoopbackAddr(tc.addr); got != tc.want {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}
