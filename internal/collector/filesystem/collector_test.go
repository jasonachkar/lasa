//go:build linux

package filesystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/diagnostics"
)

func TestMetadataOnly(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "sudoers")
	if e := os.WriteFile(p, []byte("DO NOT COLLECT THIS SECRET"), 0666); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, 0666); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("/etc/passwd", filepath.Join(root, "escape")); e != nil {
		t.Fatal(e)
	}
	c := config.Default()
	c.Roots = []string{root}
	b := (Collector{Config: c}).Collect(context.Background())
	if len(b.Files) < 2 {
		t.Fatalf("missing files: %+v", b)
	}
	for _, o := range b.Observations {
		if o.Value == "DO NOT COLLECT THIS SECRET" {
			t.Fatal("contents collected")
		}
	}
	if len(b.Diagnostics) == 0 {
		t.Fatal("symlink failure hidden")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b = (Collector{Config: c}).Collect(ctx)
	if b.Coverage.Complete {
		t.Fatal("cancel marked complete")
	}
}

func TestPolicyExclusionsAndAbsentRootsKeepCoverageComplete(t *testing.T) {
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "real"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("/etc/alternatives/awk", filepath.Join(root, "awk")); e != nil {
		t.Fatal(e)
	}
	c := config.Default()
	c.Roots = []string{root, filepath.Join(root, "absent.sock")}
	b := (Collector{Config: c}).Collect(context.Background())
	if !b.Coverage.Complete || b.Coverage.Unsupported != 2 || b.Coverage.Inconclusive != 0 || b.Coverage.Skipped != 0 {
		t.Fatalf("established exclusions must not make coverage incomplete: %+v", b.Coverage)
	}
	codes := map[string]string{}
	for _, d := range b.Diagnostics {
		codes[d.Code] = d.Cause
		if !diagnostics.IsExpected(d.Code) {
			t.Fatalf("unexpected gap diagnostic %+v", d)
		}
	}
	if !strings.Contains(codes[diagnostics.CodeSymlinkNotFollowed], "/etc/alternatives/awk") {
		t.Fatalf("symlink exclusion must record the link target, got %q", codes[diagnostics.CodeSymlinkNotFollowed])
	}
	if _, ok := codes[diagnostics.CodeNotPresent]; !ok {
		t.Fatal("an absent configured root must be recorded")
	}
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, "/awk") {
			t.Fatal("a symbolic link must not be inspected as a file")
		}
	}
}

func TestRootThroughSymlinkIsAnExplainedGap(t *testing.T) {
	base := t.TempDir()
	if e := os.Mkdir(filepath.Join(base, "real"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("real", filepath.Join(base, "link")); e != nil {
		t.Fatal(e)
	}
	c := config.Default()
	c.Roots = []string{filepath.Join(base, "link", "child")}
	b := (Collector{Config: c}).Collect(context.Background())
	if b.Coverage.Complete || len(b.Diagnostics) != 1 || !strings.Contains(b.Diagnostics[0].Cause, "symbolic link") || !strings.Contains(b.Diagnostics[0].Remediation, "canonical") {
		t.Fatalf("a root that traverses a symlink must stay an explained gap: %+v", b.Diagnostics)
	}
}

func TestSymlinkedRootCoveredByCanonicalRootKeepsCoverageComplete(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "usr", "lib", "systemd", "system")
	if e := os.MkdirAll(realDir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(base, "usr", "lib"), filepath.Join(base, "lib")); e != nil {
		t.Fatal(e)
	}
	aliasDir := filepath.Join(base, "lib", "systemd", "system")
	c := config.Default()
	c.Roots = []string{realDir, aliasDir}
	b := (Collector{Config: c}).Collect(context.Background())
	if !b.Coverage.Complete || b.Coverage.Inconclusive != 0 || b.Coverage.Unsupported != 1 {
		t.Fatalf("symlinked alias of an already-included canonical root must not break completeness: %+v %+v", b.Coverage, b.Diagnostics)
	}
	if len(b.Diagnostics) != 1 || b.Diagnostics[0].Code != diagnostics.CodeSymlinkNotFollowed {
		t.Fatalf("expected SYMLINK_NOT_FOLLOWED diagnostic for alias root, got %+v", b.Diagnostics)
	}
}

func TestKindUsesCanonicalLocations(t *testing.T) {
	const file = 0o100666
	for path, want := range map[string]string{
		"/etc/sudoers":                                              "sudoers",
		"/etc/sudoers.d/admins":                                     "sudoers",
		"/mnt/image/etc/sudoers.d/admins":                           "sudoers",
		"/tmp/x/sudoers.d/evil":                                     "other",
		"/tmp/x/sudoers":                                            "other",
		"/etc/sudoers.d/nested/file":                                "other",
		"/home/alice/.ssh/authorized_keys":                          "authorized_keys",
		"/var/lib/git/.ssh/authorized_keys2":                        "authorized_keys",
		"/tmp/authorized_keys":                                      "other",
		"/etc/systemd/system/app.service":                           "service_config",
		"/etc/systemd/system/app.service.d/override.conf":           "service_config",
		"/usr/lib/systemd/system/multi-user.target.wants/x.service": "service_config",
		"/srv/rootfs/lib/systemd/system/x.service":                  "service_config",
		"/home/alice/systemd/evil.service":                          "other",
		"/etc/systemd/journald.conf":                                "other",
		"/etc/crontab":                                              "cron",
		"/etc/anacrontab":                                           "cron",
		"/etc/cron.d/nightly":                                       "cron",
		"/mnt/image/etc/cron.daily/logrotate":                       "cron",
		"/etc/cron-backup/notes.txt":                                "other",
		"/etc/crontest":                                             "other",
		"/tmp/x/cron.d/evil":                                        "other",
		"/etc/cron.d/nested/file":                                   "other",
	} {
		if got := kind(path, file); got != want {
			t.Errorf("kind(%q) = %q, want %q", path, got, want)
		}
	}
}
