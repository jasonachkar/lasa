//go:build darwin

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestProbeMDMManagedPrefsDetectsAnyPlist(t *testing.T) {
	empty := t.TempDir()
	if got := probeMDMManagedPrefs(empty); got.State != domain.Unknown || !strings.Contains(got.Detail, "no machine-level MDM") {
		t.Fatalf("empty dir = %+v", got)
	}
	otherPlist := t.TempDir()
	if err := os.WriteFile(filepath.Join(otherPlist, "com.example.mdm.plist"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := probeMDMManagedPrefs(otherPlist); got.State != domain.Observed {
		t.Fatalf("other plist dir = %+v, want observed", got)
	}
}
