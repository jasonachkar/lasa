//go:build linux

package hardening

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestEmptyAuditRulesDirectoryIsObservedAsNoRules(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/audit/rules.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/audit/auditd.conf"), []byte("log_file = /var/log/audit/audit.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := map[string]domain.State{}
	values := map[string]string{}
	(Collector{Root: linux.FS{Root: root}}).collectAuditDeep(func(key, value, _ string, state domain.State) {
		got[key], values[key] = state, value
	})
	if got["audit.rule.identity"] != domain.Observed || values["audit.rule.identity"] != "0" {
		t.Fatalf("identity rule = %q (%s), want an observed 0", values["audit.rule.identity"], got["audit.rule.identity"])
	}
}
