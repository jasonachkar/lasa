package windows

import (
	"strings"
	"testing"
)

func TestWindowsInstallationIdentity(t *testing.T) {
	const guid = "00112233-4455-6677-8899-aabbccddeeff"
	a := InstallationID(guid)
	if a == "" || a != InstallationID(strings.ToUpper(guid)) || strings.Contains(a, "aabbccddeeff") {
		t.Fatal("unbound or exposed machine ID")
	}
	if a == InstallationID("10112233-4455-6677-8899-aabbccddeeff") {
		t.Fatal("distinct installations shared identity")
	}
	for _, value := range []string{"", "", "ws-23", "00000000-0000-0000-0000-000000000000", "00112233-4455-6677-8899-aabbccddeezz"} {
		if InstallationID(value) != "" {
			t.Fatal("weak identity accepted")
		}
	}
}
