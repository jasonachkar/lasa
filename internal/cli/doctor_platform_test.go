//go:build darwin

package cli

import (
	"encoding/json"
	"testing"
)

func TestDoctorDarwinIncludesNativeCGoAndVulnDBChecks(t *testing.T) {
	checks, _ := collectPlatformDoctorChecks()
	seen := map[string]bool{}
	for _, c := range checks {
		seen[c.Name] = true
	}
	for _, want := range []string{"native_cgo_probes", "offline_vuln_db"} {
		if !seen[want] {
			raw, _ := json.Marshal(checks)
			t.Fatalf("missing doctor check %q in %s", want, string(raw))
		}
	}
}
