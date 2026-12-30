package netsec

import "testing"

func TestSensitiveShareableTokenAndHelpers(t *testing.T) {
	sensitive := []string{
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"192.168.1.10/24",
		"192.168.1.10:8080",
		"100.64.0.5",
		"127.0.0.1",
		"169.254.1.2",
		"224.0.0.1",
		"255.255.255.255",
		"0.0.0.0",
		"fe80::1",
		"fe80::1%eth0",
		"[fe80::1%eth0]:443",
		"[fe80::1]",
		"[fd00::1]",
		"[::1]",
		"::ffff:192.168.1.10",
		"fd12:3456:789a::1",
		"aa:bb:cc:dd:ee:ff",
		"aa-bb-cc-dd-ee-ff",
		"aabbccddeeff",
		"neigh:deadbeef",
		"host-192.168.1.10",
		"seen-192.168.1.10.",
		"v1.192.168.1.10",
		"fe80--1%eth0",
	}
	for _, tok := range sensitive {
		if !SensitiveShareableToken(tok) {
			t.Errorf("SensitiveShareableToken(%q) = false, want true", tok)
		}
	}

	benign := []string{
		"",
		"   ",
		"example.com",
		"8.8.8.8",
		"2001:4860:4860::8888",
		"version-1.2.3.4",
		"gateway",
		"eth0",
	}
	for _, tok := range benign {
		if SensitiveShareableToken(tok) {
			t.Errorf("SensitiveShareableToken(%q) = true, want false", tok)
		}
	}

	if colonlessMACValue("AABBCCDDEEFF") != "aabbccddeeff" {
		t.Fatalf("unexpected colonlessMACValue normalization")
	}
	if colonlessMACValue("neigh:001122334455") != "001122334455" {
		t.Fatalf("unexpected neigh: colonlessMACValue normalization")
	}
	if colonlessMACValue("zzzzzzzzzzzz") != "" {
		t.Fatalf("expected non-hex colonlessMACValue to return empty")
	}
}
