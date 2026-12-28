package fleet

import (
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestFleetIntegrationBindingValidatesBeforePersistence(t *testing.T) {
	now := time.Now().UTC()
	good := func() State {
		st := State{Schema: StateSchema, OrganizationScope: "project", UpdatedAt: now}
		if err := st.Enroll("edge", netsec.AssetFirewall, "project", "fixture-authorization", "24h", time.Hour, now); err != nil {
			t.Fatal(err)
		}
		return st
	}
	const marker = "OrchidAuthzFixture"
	for _, tc := range []struct{ id, origin, env, user, path, cidr string }{
		{"opnsense-api", "https://user:" + marker + "@edge.invalid", "OPN_KEY", "OPN_USER", "", "10.0.0.0/24"},
		{"opnsense-api", "https://edge.invalid/api?auth=" + marker, "OPN_KEY", "OPN_USER", "", "10.0.0.0/24"},
		{"opnsense-api", "https://edge.invalid", "OPN_KEY", "OPN_USER", "", "0.0.0.0/0"},
		{"opnsense-api", "https://edge.invalid", "OPN_KEY", "OPN_USER", "", "10.0.0.8/24"},
		{"opnsense-api", "https://edge.invalid", "OPN_KEY", "OPN_USER", "", ""},
		{"opnsense-api", "https://edge.invalid", "OPN_KEY", "OPN_USER", "/offline", "10.0.0.0/24"},
		{"opnsense-api", "https://edge.invalid", "AWS_SECRET_ACCESS_KEY", "OPN_USER", "", "10.0.0.0/24"},
		{"opnsense-api", "https://edge.invalid", "OPN_KEY", "", "", "10.0.0.0/24"},
		{"opnsense-api", "https://10.0.1.1", "OPN_KEY", "OPN_USER", "", "10.0.0.0/24"},
		{"opnsense-api", "http://edge.invalid", "OPN_KEY", "OPN_USER", "", "10.0.0.0/24"},
		{"unregistered", "https://edge.invalid", "OPN_KEY", "OPN_USER", "", "10.0.0.0/24"},
		{"printer-https", "https://edge.invalid", "PRN_TOKEN", "", "", "10.0.0.0/24"},
	} {
		st := good()
		var scope []string
		if tc.cidr != "" {
			scope = []string{tc.cidr}
		}
		err := st.BindIntegration("edge", tc.id, tc.origin, tc.env, tc.user, tc.path, scope)
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("accepted or disclosed an invalid %s grant", tc.id)
		}
		if st.Devices[0].Origin != "" || st.Devices[0].ProviderID != "" {
			t.Error("mutation survived failed binding")
		}
	}
	st := good()
	d := &st.Devices[0]
	d.ProviderID = "opnsense-api"
	d.CredentialEnv = "OPN_KEY"
	d.UsernameEnv = "OPN_USER"
	d.Origin = "https://user:" + marker + "@router.invalid"
	d.AllowedCIDRs = []string{"10.0.0.0/24"}
	if err := validateState(st); err == nil || strings.Contains(err.Error(), marker) {
		t.Error("untrusted saved authorization was accepted or disclosed")
	}
}

func TestBindingRejectsReusingAHostIdentity(t *testing.T) {
	now := time.Now().UTC()
	key, err := evidence.GenerateKeyPair("test lab", now)
	if err != nil {
		t.Fatal(err)
	}
	st := State{Schema: StateSchema, UpdatedAt: now}
	for _, id := range []string{"one", "two"} {
		if err := st.Enroll(id, netsec.AssetLinuxServer, "project", "fixture-"+id, "24h", time.Hour, now); err != nil {
			t.Fatal(err)
		}
	}
	if err = st.BindIdentity("one", key.Record); err != nil {
		t.Fatal(err)
	}
	if err = st.BindIdentity("two", key.Record); err == nil {
		t.Error("accepted a cloned enrollment identity")
	}
	st.Devices[0].IdentityKeyID = "ed25519:" + strings.Repeat("0", 32)
	if err = validateState(st); err == nil {
		t.Error("mismatched signing key fingerprint in saved state")
	}
}
