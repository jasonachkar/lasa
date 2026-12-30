package deviceprovider

import (
	"strings"
	"testing"
)

func TestIncompleteDeviceResponsesCannotConclude(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parse  func([]byte) (bool, bool)
		inputs []string
	}{
		{"management", mikrotikEncryptedOnly, []string{
			`[{"name":"ssh","disabled":"false"}]`, `[{"name":"telnet"}]`, `[{"name":"telnet","disabled":"false","disabled":"true"}]`,
			`[{"name":"telnet","disabled":true},{"name":"telnet","disabled":false}]`, `[{"name":"www","disabled":2}]`}},
		{"communities", mikrotikLegacySNMPDisabled, []string{`null`, `[{}]`}},
		{"syslog", opnsenseRemoteLogging, []string{
			`{}`, `{"status":{"hostname":"unrelated"}}`, `{"syslog":{"destinations":{"destination":[{"hostname":"logs.example"}]}}}`,
			`{"syslog":{"destinations":{"destination":[{"enabled":"1","hostname":"localhost."}]}}}`,
			`{"syslog":{"destinations":{"destination":[{"enabled":"1","hostname":"::ffff:127.0.0.1"}]}}}`}},
		{"access-lists", opnsenseResolverRestricted, []string{
			`{"networks":"invalid"}`, `{"unbound":{"acls":{"acl":[{"action":"allow","enabled":"1","networks":"public"}]}}}`,
			`{"unbound":{"acls":{"acl":[{"action":"allow","enabled":"0","networks":"10.0.0.0/8"}]}}}`}},
		{"printer", printerLegacyDisabled, []string{
			`<ProductConfigDyn><NetworkServices><Telnet/></NetworkServices></ProductConfigDyn>`,
			`<ProductConfigDyn><NetworkServices><Telnet enabled="false"/></NetworkServices></ProductConfigDyn>`,
			`<ProductConfigDyn><NetworkServices><Telnet enabled="invalid"/></NetworkServices></ProductConfigDyn>`,
			`<Unknown><HTTP enabled="true"/></Unknown>`}},
		{"vSphere", vsphereAccessEnabled, []string{`null`, `2`, `{"enabled":true,"enabled":false}`, `{"enabled":8}`}},
		{"Proxmox", proxmoxFirewallEnabled, []string{`{"data":{"enable":-1}}`, `{"enable":1}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, s := range tc.inputs {
				if v, known := tc.parse([]byte(s)); known {
					t.Errorf("concluded %t from %s", v, s)
				}
			}
		})
	}
	if _, ok := vsphereNTPCount([]byte("null")); ok {
		t.Error("null NTP inventory reported as empty")
	}
}

func TestVendorFieldsDoNotCopyFreeText(t *testing.T) {
	const marker = "CanarySensitiveFixture1044"
	for _, data := range []string{
		`{"version":"Bearer CanarySensitiveFixture1044","product_version":{"token":"` + marker + `"}}`,
		`{"data":{"version":"CanarySensitiveFixture1044","policy_in":"CanarySensitiveFixture1044"}}`,
		`{"product":{"product_version":"CanarySensitiveFixture1044"},"architecture":"CanarySensitiveFixture1044"}`,
	} {
		if strings.Contains(stringify(Result{Observations: observeInventory([]byte(data))}), marker) || strings.Contains(proxmoxFirewallPolicy([]byte(data)), marker) {
			t.Errorf("provider retained an arbitrary string")
		}
	}
}

func TestPrinterProtocolEvidenceCompleteAndWeak(t *testing.T) {
	raw := `<ProductConfigDyn><NetworkServices><Telnet enabled="false"/><FTP enabled="false"/><HTTP enabled="false"/><SNMPv1 enabled="false"/><SNMPv2c enabled="false"/></NetworkServices></ProductConfigDyn>`
	if disabled, ok := printerLegacyDisabled([]byte(raw)); !disabled || !ok {
		t.Error("complete disabled configuration was lost")
	}
	weak := strings.Replace(raw, `SNMPv2c enabled="false"`, `SNMPv2c enabled="true"`, 1)
	if disabled, ok := printerLegacyDisabled([]byte(weak)); disabled || !ok {
		t.Error("SNMPv2c was explicitly enabled")
	}
}
