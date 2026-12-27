package darwin

import (
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// A missing managed profile only means "not applicable" on a Mac that is shown
// not to be managed.
func TestMissingProfileApplicabilityNeedsEnrollmentEvidence(t *testing.T) {
	const key = "mac4.pl.com_apple_security_firewall.enablefirewall"
	collect := func(h *darwinplat.MemoryHost) domain.Observation {
		b := V4Collector{Host: h, HostID: "host"}.Collect(t.Context())
		return observationByKey(t, domain.Snapshot{Observations: b.Observations}, key)
	}
	managed := func(h *darwinplat.MemoryHost) {
		h.Dirs["/Library/Managed Preferences"] = []string{"com.example.other.plist"}
	}
	for name, tc := range map[string]struct {
		setup func(*darwinplat.MemoryHost)
		want  domain.State
	}{
		"not enrolled": {func(*darwinplat.MemoryHost) {}, domain.NotApplicable},
		"enrolled":     {managed, domain.Unknown},
		"activation record": {func(h *darwinplat.MemoryHost) {
			h.Files["/var/db/ConfigurationProfiles/Settings/.cloudConfigHasActivationRecord"] = []byte{}
		}, domain.Unknown},
		"cannot tell": {func(h *darwinplat.MemoryHost) {
			managed(h)
			h.StatErrors = map[string]error{"/var/db/ConfigurationProfiles/Settings/.cloudConfigHasActivationRecord": os.ErrPermission}
			h.Dirs["/Library/Managed Preferences"] = nil
		}, domain.Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			h := darwinplat.NewMemoryHost()
			tc.setup(h)
			if got := collect(h); got.State != tc.want {
				t.Fatalf("state = %s (%q), want %s", got.State, got.Value, tc.want)
			}
		})
	}
}
