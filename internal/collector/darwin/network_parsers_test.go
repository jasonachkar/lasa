package darwin

import "testing"

func TestParsePFConfAndUnsafeRules(t *testing.T) {
	cases := []struct {
		name      string
		conf      string
		wantValid bool
		wantBlock bool
	}{
		{"empty", "# comment only\n\n", false, false},
		{"block in all", "block in all\n", true, true},
		{"block drop in all with inline comment", "block drop in all # default deny\n", true, true},
		{"block double spaces", "block  drop  in  all  no state\n", true, true},
		{"block return all", "block return in all\n", true, true},
		{"block all", "block all\n", true, true},
		{"block in all restricted by from subnet is not default block", "block in all from 10.0.0.0/8\n", true, false},
		{"block in all restricted by on iface is not default block", "block in all on en0\n", true, false},
		{"block in all restricted by port is not default block", "block in all to any port 23\n", true, false},
		{"pass only", "pass out all keep state\n", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			valid, block := parsePFConf(tc.conf)
			if valid != tc.wantValid || block != tc.wantBlock {
				t.Errorf("parsePFConf(%q) = (valid=%v, block=%v), want (%v, %v)", tc.conf, valid, block, tc.wantValid, tc.wantBlock)
			}
		})
	}

	unsafeCases := []struct {
		rule string
		want bool
	}{
		{"pass in quick all\n", true},
		{"pass  in  all # wide open\n", true},
		{"pass quick all\n", true},
		{"pass all\n", true},
		{"pass all keep state\n", true},
		{"pass in on en0 proto tcp to any port 22\n", false},
		{"# pass all\n", false},
	}
	for _, tc := range unsafeCases {
		if got := hasUnsafePFRule(tc.rule); got != tc.want {
			t.Errorf("hasUnsafePFRule(%q) = %v, want %v", tc.rule, got, tc.want)
		}
	}
}

func TestParseNSMBConfSigningRequired(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		want  bool
		found bool
	}{
		{"default section no", "[default]\nsigning_required=no\n", false, true},
		{"default section spaced yes", "[default]\nsigning_required = yes # enforced\n", true, true},
		{"pre-section global true", "signing_required = true\n", true, true},
		{"per-server section ignored for global policy", "[fileserver.local]\nsigning_required=yes\n", false, false},
		{"per-server before default", "[other]\nsigning_required=yes\n[default]\nsigning_required=no\n", false, true},
		{"empty", "# comment\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, found := parseNSMBSigningRequired(tc.raw)
			if found != tc.found || got != tc.want {
				t.Errorf("parseNSMBSigningRequired(%q) = (%v, %v), want (%v, %v)", tc.raw, got, found, tc.want, tc.found)
			}
		})
	}
}

func TestParseCUPSBrowsingAndSSHDConfigEdgeCases(t *testing.T) {
	if !parseCUPSBrowsing("Browsing On#legacy\n") {
		t.Error("expected Browsing On#legacy to parse as true")
	}
	if parseCUPSBrowsing("Browsing Off # On\n") {
		t.Error("expected Browsing Off # On to parse as false")
	}
	if parseCUPSBrowsing("# Browsing On\n") {
		t.Error("expected commented Browsing On to parse as false")
	}
	if !parseCUPSBrowsing("Browsing Off\nBrowsing On\n") {
		t.Error("expected last-directive-wins Browsing On to parse as true")
	}
	if parseCUPSBrowsing("Browsing On\nBrowsing Off\n") {
		t.Error("expected last-directive-wins Browsing Off to parse as false")
	}

	opts := map[string]string{}
	parseSSHDConfig("Banner \"/etc/#banner\"\nPermitRootLogin=no # strict\nPasswordAuthentication = no\n", opts)
	if opts["banner"] != "\"/etc/#banner\"" {
		t.Errorf("quoted # in Banner truncated: got %q", opts["banner"])
	}
	if opts["permitrootlogin"] != "no" {
		t.Errorf("PermitRootLogin=no not parsed: got %q", opts["permitrootlogin"])
	}
	if opts["passwordauthentication"] != "no" {
		t.Errorf("PasswordAuthentication = no not parsed: got %q", opts["passwordauthentication"])
	}
}
