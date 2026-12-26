package assessment

import (
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestGitHelperRequiresTypedPrivacySafeEvidence(t *testing.T) {
	for _, c := range DarwinCatalog() {
		if c.ID != "LASA-MACOS-WKL-009" {
			continue
		}
		for value, want := range map[string]domain.ControlStatus{"osxkeychain": domain.ControlPass, "none": domain.ControlPass, "store": domain.ControlFail, "!fixture command": domain.ControlUnknown, "configured": domain.ControlUnknown, "custom": domain.ControlUnknown} {
			ctx := &EvalContext{Obs: makeObsMap(map[string]string{"macos.workloads.git.credential_helper": value}, domain.Observed)}
			got := c.Evaluate(ctx)
			if got.Status != want || strings.Contains(got.Actual+got.Reason, "fixture command") {
				t.Errorf("%s: got %s, want %s", c.ID, got.Status, want)
			}
		}
		return
	}
	t.Fatal("missing Git helper control")
}
