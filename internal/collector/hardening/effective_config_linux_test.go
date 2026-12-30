//go:build linux

package hardening

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/platform/linux"
)

func configTree(t *testing.T, files map[string]string) linux.FS {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return linux.FS{Root: root}
}

// sshd, sudo and nginx read a drop-in directory only when told to.
func TestDropInsNeedAnIncludeWhereTheApplicationDoes(t *testing.T) {
	for main, dropIn := range map[string]string{
		"etc/ssh/sshd_config":  "etc/ssh/sshd_config.d/10.conf",
		"etc/nginx/nginx.conf": "etc/nginx/conf.d/10.conf",
	} {
		root := configTree(t, map[string]string{main: "Port 22\n", dropIn: "passwordauthentication no\n"})
		got, _, err := resolveEffectiveConfig(root, main)
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := got["passwordauthentication"]; ok {
			t.Errorf("%s: applied an unincluded drop-in: %q", main, v)
		}
	}
}

func TestUnreadDropInLeavesTheConfigurationUnknown(t *testing.T) {
	const main = "etc/systemd/logind.conf"
	root := configTree(t, map[string]string{main: "KillUserProcesses=yes\n", "srv/weak.conf": "KillUserProcesses=no\n"})
	dir := filepath.Join(root.Root, "etc/systemd/logind.conf.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "10-weak.conf")
	if err := os.Symlink("../../../srv/weak.conf", link); err != nil {
		t.Fatal(err)
	}
	if got, _, err := resolveEffectiveConfig(root, main); err == nil {
		t.Fatalf("reported %v although a drop-in was not read", got)
	}

	// A link to /dev/null masks a drop-in, so there is nothing to read.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", link); err != nil {
		t.Fatal(err)
	}
	got, _, err := resolveEffectiveConfig(root, main)
	if err != nil || got["killuserprocesses"] != "yes" {
		t.Fatalf("masked drop-in: %v %v", got, err)
	}
}

// "#includedir" is a directive to sudo, not a comment, and sudo ignores names
// containing a dot.
func TestSudoHashIncludeDir(t *testing.T) {
	root := configTree(t, map[string]string{
		"etc/sudoers":                 "#includedir /etc/sudoers.d\n",
		"etc/sudoers.d/10-pty":        "Defaults use_pty\n",
		"etc/sudoers.d/20-old.rpmnew": "Defaults !use_pty\n",
	})
	got, _, err := resolveEffectiveConfig(root, "etc/sudoers")
	if err != nil || got["use_pty"] != "1" {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestIncludeBudgetLeavesTheConfigurationUnknown(t *testing.T) {
	files := map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"}
	for i := range 200 {
		files[fmt.Sprintf("etc/ssh/sshd_config.d/%03d.conf", i)] = "Port 22\n"
	}
	if got, _, err := resolveEffectiveConfig(configTree(t, files), "etc/ssh/sshd_config"); err == nil {
		t.Fatalf("reported %v from a partial read", got)
	}
}

func TestSudoDefaultsExactDirectiveAndCommaList(t *testing.T) {
	root := configTree(t, map[string]string{
		"etc/sudoers": "" +
			"Defaults env_reset,use_pty,!tty_tickets,logfile=\"/var/log/sudo.log\",env_keep+=\"FOO\"\n" +
			"Defaults:backup !use_pty\n" +
			"Defaults@web !env_reset\n" +
			"Defaults>root !use_pty\n" +
			"Defaults!reboot !use_pty\n" +
			"DefaultsFoo use_pty=0\n",
	})
	got, _, err := resolveEffectiveConfig(root, "etc/sudoers")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"env_reset":   "1",
		"use_pty":     "1",
		"tty_tickets": "0",
		"logfile":     "/var/log/sudo.log",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q, want %q (all=%v)", k, got[k], w, got)
		}
	}
	if _, bad := got["env_keep+"]; bad {
		t.Errorf("unexpected env_keep+ key in %v", got)
	}
}

type errModprobeReader struct {
	linux.Reader
	failFile string
	err      error
}

func (r errModprobeReader) Read(p string) ([]byte, error) {
	if p == r.failFile {
		return nil, r.err
	}
	return r.Reader.Read(p)
}

func TestLoadAllModprobeTextPropagatesReadError(t *testing.T) {
	root := configTree(t, map[string]string{
		"etc/modprobe.d/10-ok.conf":     "install adfs /bin/false\n",
		"etc/modprobe.d/20-denied.conf": "install befs /bin/false\n",
	})
	c := V4Collector{Root: errModprobeReader{
		Reader:   root,
		failFile: "etc/modprobe.d/20-denied.conf",
		err:      os.ErrPermission,
	}}
	got := c.loadAllModprobeText()
	if !errors.Is(got.err, os.ErrPermission) {
		t.Fatalf("expected ErrPermission from unreadable modprobe.d file, got text=%q err=%v", got.text, got.err)
	}

	// A symlink to /dev/null masks a modprobe.d file and must not fail.
	maskDir := filepath.Join(root.Root, "etc/modprobe.d")
	maskLink := filepath.Join(maskDir, "30-masked.conf")
	if err := os.Symlink("/dev/null", maskLink); err != nil {
		t.Fatal(err)
	}
	c2 := V4Collector{Root: errModprobeReader{
		Reader:   root,
		failFile: "etc/modprobe.d/30-masked.conf",
		err:      os.ErrPermission,
	}}
	got2 := c2.loadAllModprobeText()
	if got2.err != nil {
		t.Fatalf("masked modprobe.d symlink should be skipped, got err=%v", got2.err)
	}
}

func TestLoadAllModprobeTextMergedUsrLibSymlink(t *testing.T) {
	root := configTree(t, map[string]string{
		"etc/modprobe.d/10-etc.conf":     "install adfs /bin/false\n",
		"usr/lib/modprobe.d/20-usr.conf": "install befs /bin/false\n",
	})
	if err := os.Symlink("usr/lib", filepath.Join(root.Root, "lib")); err != nil {
		t.Fatal(err)
	}
	got := (V4Collector{Root: root}).loadAllModprobeText()
	if got.err != nil {
		t.Fatalf("merged-/usr lib symlink should be skipped, got err=%v", got.err)
	}
	if !strings.Contains(got.text, "install adfs /bin/false") || !strings.Contains(got.text, "install befs /bin/false") {
		t.Fatalf("expected entries from both etc/modprobe.d and usr/lib/modprobe.d, got %q", got.text)
	}
}

func TestResolveEffectiveConfigQuotedHashAndTabInclude(t *testing.T) {
	root := configTree(t, map[string]string{
		"etc/sudoers":          "#includedir\t/etc/sudoers.d\nDefaults logfile=\"/var/log/#sudo.log\", use_pty\n",
		"etc/sudoers.d/10-tab": "Defaults env_reset # keep env clean\n",
		"etc/ssh/sshd_config":  "Banner \"/etc/#banner\"\n",
	})
	sudoGot, _, err := resolveEffectiveConfig(root, "etc/sudoers")
	if err != nil {
		t.Fatal(err)
	}
	if sudoGot["logfile"] != "/var/log/#sudo.log" {
		t.Errorf("logfile = %q, want \"/var/log/#sudo.log\"", sudoGot["logfile"])
	}
	if sudoGot["use_pty"] != "1" {
		t.Errorf("use_pty = %q, want \"1\"", sudoGot["use_pty"])
	}
	if sudoGot["env_reset"] != "1" {
		t.Errorf("tab-delimited #includedir missed env_reset: %v", sudoGot)
	}

	sshGot, _, err := resolveEffectiveConfig(root, "etc/ssh/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if sshGot["banner"] != "/etc/#banner" {
		t.Errorf("banner = %q, want \"/etc/#banner\"", sshGot["banner"])
	}
}
