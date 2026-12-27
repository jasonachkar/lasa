package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/fleet"
)

func TestEnrolledProviderWithScopedSiteHasPrivateBinding(t *testing.T) {
	state := filepath.Join(t.TempDir(), "registry", "state.json")
	if _, _, err := runFleetCLI(t, "fleet", "init", "--state", state, "--scope", "unit"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LASA_ENROLL_TOKEN", "fixture-enroll-controller")
	const site = "12345678-abcd-1234-1234-123456789abc"
	args := []string{"fleet", "enroll", "--state", state, "--scope", "unit", "--asset", "ap-east", "--class", "wireless_ap", "--provider", "unifi-api", "--origin", "https://controller.invalid:8443", "--credential-env", "UNIFI_KEY", "--cidr", "192.168.50.0/24", "--unifi-site"}
	if _, _, err := runFleetCLI(t, append(args, "../wrong")...); err == nil {
		t.Fatal("accepted malformed scope")
	}
	if _, _, err := runFleetCLI(t, append(args, site)...); err != nil {
		t.Fatal(err)
	}
	st, err := fleet.Load(state)
	if err != nil || len(st.Devices) != 1 || st.Devices[0].ProviderID != "unifi-api" {
		t.Fatal("incomplete provider binding", err)
	}
	out, _, err := runFleetCLI(t, "fleet", "status", "--format", "json", "--state", state)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"ap-east", "192.168.50.", "controller.invalid", site, "UNIFI_KEY", st.Devices[0].AuthFingerprint, "fixture-enroll-controller"} {
		if strings.Contains(out, needle) {
			t.Error("private enrollment properties in status export")
		}
	}
}
