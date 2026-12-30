//go:build darwin

package cli

import (
	"encoding/json"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func TestDoctorDarwinIncludesNativeCGoAndVulnDBChecks(t *testing.T) {
	checks, _ := collectPlatformDoctorChecks()
	byName := map[string]DoctorCheck{}
	for _, c := range checks {
		byName[c.Name] = c
	}
	for _, want := range []string{"native_cgo_probes", "offline_vuln_db"} {
		if _, ok := byName[want]; !ok {
			raw, _ := json.Marshal(checks)
			t.Fatalf("missing doctor check %q in %s", want, string(raw))
		}
	}
	wantState := domain.Unknown
	if darwinplat.NativeCGOEnabled {
		wantState = domain.Observed
	}
	if got := byName["native_cgo_probes"].State; got != wantState {
		t.Fatalf("native_cgo_probes.State = %q, want %q (NativeCGOEnabled=%v)", got, wantState, darwinplat.NativeCGOEnabled)
	}
}
