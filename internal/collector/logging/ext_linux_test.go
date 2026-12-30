//go:build linux

package logging

import "testing"

func TestParseRsyslogForwardingTLS(t *testing.T) {
	cases := []struct {
		name    string
		conf    string
		wantFwd bool
		wantTLS bool
	}{
		{"plaintext omfwd StreamDriverMode=0", `action(type="omfwd" target="log.example.com" StreamDriverMode="0")`, true, false},
		{"encrypted omfwd gtls mode=1", `action(type="omfwd" target="log.example.com" StreamDriver="gtls" StreamDriverMode="1")`, true, true},
		{"legacy ActionSendStreamDriver ossl", "$ActionSendStreamDriver ossl\n$ActionSendStreamDriverMode 1\n*.* @@log.example.com:6514\n", true, true},
		{"legacy StreamDriverMode 0 only", "$ActionSendStreamDriverMode 0\n*.* @@log.example.com:514\n", true, false},
		{"comment mentions gtls and @@", "# *.* @@log.example.com with gtls\n", false, false},
		{"global DefaultNetstreamDriver gtls", `global(DefaultNetstreamDriver="gtls")`, false, true},
		{"action StreamDriverMode right after paren", `action(StreamDriverMode="1" type="omfwd")`, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fwd, tls := parseRsyslogForwarding([]byte(tc.conf))
			if fwd != tc.wantFwd || tls != tc.wantTLS {
				t.Errorf("parseRsyslogForwarding = (fwd=%v, tls=%v), want (%v, %v)", fwd, tls, tc.wantFwd, tc.wantTLS)
			}
		})
	}
}

func TestParseChronyNTS(t *testing.T) {
	cases := []struct {
		name string
		conf string
		want bool
	}{
		{"pool with nts", "pool time.cloudflare.com iburst nts\n", true},
		{"server with nts", "server ntp.example.com iburst nts\n", true},
		{"commented nts ignored", "server ntp.example.com iburst # nts\n", false},
		{"non-source directive ignored", "log nts\n", false},
		{"plain iburst", "pool pool.ntp.org iburst\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseChronyNTS([]byte(tc.conf)); got != tc.want {
				t.Errorf("parseChronyNTS(%q) = %v, want %v", tc.conf, got, tc.want)
			}
		})
	}
}
