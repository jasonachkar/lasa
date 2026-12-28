package deviceprovider

import (
	"context"
	"net"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestSNMPRejectsCredentialURLsAmbiguousNamesAndEmptyReadings(t *testing.T) {
	for _, name := range []string{"http://device.test", "snmp://op:Orchid@device.test:161", "snmp://device.test?a=b", "snmp://device.test/admin", "device.test:", "device.test/path", "[::1", "snmp://", "snmp://device.test#fragment"} {
		if _, _, err := snmpTarget(name); err == nil {
			t.Errorf("accepted non-origin SNMP target %q", name)
		}
	}
	t.Setenv("SNMP_USER", "fixture-user")
	t.Setenv("SNMP_AUTH", "fixture-auth")
	target := Target{AssetID: "device", Scope: "lab", Class: netsec.AssetRouter, UsernameEnv: "SNMP_USER", CredentialEnv: "SNMP_AUTH", Authorized: true, Origin: "localhost:161", AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}}
	var calls int
	get := func(_ context.Context, host string, _ uint16, _ string, _ string, _ string) (snmpInventory, error) {
		calls++
		if net.ParseIP(host) == nil {
			t.Error("passed a DNS name to the SNMP client")
		}
		return snmpInventory{}, nil
	}

	_, _ = (SNMPv3{get: get}).Collect(t.Context(), target)
	target.Origin = "127.0.0.1:161"
	calls = 0
	if r, err := (SNMPv3{get: get}).Collect(t.Context(), target); err == nil || len(r.Evidence) > 0 || calls != 1 {
		t.Error("empty SNMP response recorded as successful inventory")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls = 0
	if _, err := (SNMPv3{get: get}).Collect(ctx, target); err == nil || calls > 0 {
		t.Error("canceled SNMP collection reached the client")
	}
}
