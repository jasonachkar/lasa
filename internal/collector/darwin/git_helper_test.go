package darwin

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestGitHelperClassificationNeverStoresCommands(t *testing.T) {
	for _, tt := range []struct {
		name, body, want string
		state            domain.State
	}{
		{"keychain", "helper = osxkeychain", "osxkeychain", domain.Observed},
		{"custom", "helper = !command FixtureGitCanary47811", "", domain.Unknown},
		{"argument", "helper = store --file /FixtureGitCanary47811", "store", domain.Observed},
		{"quoted", "helper = \"store --file /FixtureGitCanary47811\"", "store", domain.Observed},
		{"multiple", "helper = osxkeychain\nhelper = store", "store", domain.Observed},
		{"reset", "helper = store\nhelper =\nhelper = cache", "cache", domain.Observed},
		{"other section", "helper = store\n[credential \"https://test.invalid\"]\nhelper =", "store", domain.Observed},
		{"opaque after safe", "helper = osxkeychain\nhelper = /private/FixtureGitCanary47811", "", domain.Unknown},
		{"conditional include", "helper = osxkeychain\n[includeIf \"gitdir:~/work\"]\npath = other.conf", "", domain.Unknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := makeHardenedMacFixture()
			h.Files["/Users/alice/.gitconfig"] = []byte("[credential]\n" + tt.body + "\n")
			batch := (CertsLogsMDMSoftwareCollector{Host: h, HostID: "host"}).Collect(context.Background())
			raw, err := json.Marshal(batch)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte("FixtureGitCanary47811")) {
				t.Error("credential command entered the collection batch")
			}
			for _, o := range batch.Observations {
				if o.Key != "macos.workloads.git.credential_helper" {
					continue
				}
				domain.SanitizeObservation(&o)
				if o.State != tt.state || o.Value != tt.want {
					t.Errorf("helper classified incorrectly, state=%s", o.State)
				}
				return
			}
			t.Fatal("missing observation")
		})
	}
}
