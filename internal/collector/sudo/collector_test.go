//go:build linux

package sudo

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
	dirs  map[string][]string
	errs  map[string]error
}

func (m memReader) Read(p string) ([]byte, error) {
	if e, ok := m.errs[p]; ok {
		return nil, e
	}
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (m memReader) Names(p string, limit int) ([]string, bool, error) {
	if d, ok := m.dirs[p]; ok {
		return d[:min(limit, len(d))], len(d) > limit, nil
	}
	return nil, false, fs.ErrNotExist
}

func TestSudoCollectorParsesIncludesAndUnsafeRules(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/sudoers":          "Defaults env_reset, use_pty, logfile=\"/var/log/sudo.log\", secure_path=\"/usr/sbin:/usr/bin\"\nDefaults env_keep += \"LD_PRELOAD\"\n@includedir /etc/sudoers.d\n",
			"etc/sudoers.d/99-dev": "dev ALL=(ALL) NOPASSWD: ALL\n",
		},
		dirs: map[string][]string{"etc/sudoers.d": {"99-dev"}},
	}
	stat := func(path string) (uint32, uint32, uint32, error) { return 0o440, 0, 0, nil }
	b := (Collector{Root: root, Stat: stat, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["sudo.nopasswd_all"].Value != "1" {
		t.Fatalf("expected 1 NOPASSWD:ALL rule, got %+v", obs["sudo.nopasswd_all"])
	}
	if obs["sudo.unsafe_env_keep"].Value != "1" {
		t.Fatalf("expected 1 unsafe env_keep (LD_PRELOAD), got %+v", obs["sudo.unsafe_env_keep"])
	}
	if obs["sudo.use_pty"].Value != "true" || obs["sudo.logfile"].Value != "true" {
		t.Fatalf("expected use_pty and logfile true: %+v %+v", obs["sudo.use_pty"], obs["sudo.logfile"])
	}
}

func TestSudoCollectorPermissionDeniedStaysUnknown(t *testing.T) {
	root := memReader{
		errs: map[string]error{"etc/sudoers": fs.ErrPermission},
	}
	stat := func(path string) (uint32, uint32, uint32, error) { return 0o440, 0, 0, nil }
	b := (Collector{Root: root, Stat: stat, HostID: "h1"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "sudo.nopasswd_all" && o.State != domain.Unknown {
			t.Fatalf("unreadable sudoers must be Unknown, got %+v", o)
		}
	}
}

func TestHasNoPasswdAllAccuracy(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{"dev ALL=(ALL) NOPASSWD: ALL", true},
		{"dev ALL=(ALL) NOPASSWD:ALL", true},
		{"dev ALL=(ALL:ALL) NOPASSWD: /bin/true, ALL", true},
		{"dev ALL=(ALL) NOPASSWD: SETENV: ALL", true},
		{"dev ALL=(ALL) NOPASSWD: ALL, !/usr/bin/passwd", true},
		// Restricted commands must NOT be flagged as unrestricted NOPASSWD: ALL.
		{"alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp", false},
		{"alice ALL=(ALL) NOPASSWD: /usr/bin/apt update", false},
		{"alice ALL=(root) NOPASSWD: /usr/bin/wall", false},
		{"alice ALL=(ALL) NOPASSWD: /usr/bin/id, PASSWD: ALL", false},
		{"alice ALL=(ALL) ALL", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := hasNoPasswdAll(tc.line); got != tc.want {
			t.Errorf("hasNoPasswdAll(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
	if isSudoDefaultsDirective("Defaultsville") {
		t.Error("expected user Defaultsville not to be treated as Defaults directive")
	}
	if !isSudoDefaultsDirective("Defaults:alice") || !isSudoDefaultsDirective("Defaults") {
		t.Error("expected Defaults and Defaults:alice to be recognized")
	}
}

func TestIsUnrestrictedDoasPermit(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{"permit nopass :wheel", true},
		{"permit\tnopass\talice as root", true},
		{"permit nopass alice # not cmd restricted", true},
		{"permit nopass alice cmd /usr/bin/reboot", false},
		{"permit nopassuser as root", false},
		{"permit persist alice as root", false},
		{"deny nopass bob", false},
		{"# permit nopass alice", false},
	}
	for _, tc := range cases {
		if got := isUnrestrictedDoasPermit(tc.line); got != tc.want {
			t.Errorf("isUnrestrictedDoasPermit(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestSudoersQuoteAwareCommentsTabIncludesAndEnvKeepRemoval(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/sudoers": strings.Join([]string{
				`Defaults logfile="/var/log/#sudo.log", timestamp_timeout=0`,
				`Defaults env_keep -= "LD_PRELOAD"`,
				`#1000 ALL=(ALL) NOPASSWD: ALL`,
				"@includedir\t/etc/sudoers.d",
			}, "\n") + "\n",
			"etc/sudoers.d/10-tab": "Defaults use_pty # enabled\n",
		},
		dirs: map[string][]string{"etc/sudoers.d": {"10-tab"}},
	}
	st := &sudoPolicyState{
		envReset:         true,
		timestampTimeout: 15,
		visited:          map[string]bool{},
	}
	parseSudoers(root, "etc/sudoers", root.files["etc/sudoers"], 0, st)
	if st.logfile != "/var/log/#sudo.log" {
		t.Errorf("logfile = %q, want \"/var/log/#sudo.log\"", st.logfile)
	}
	if st.timestampTimeout != 0 {
		t.Errorf("timestampTimeout = %d, want 0", st.timestampTimeout)
	}
	if len(st.unsafeEnvKeep) != 0 {
		t.Errorf("env_keep -= LD_PRELOAD reported unsafe: %v", st.unsafeEnvKeep)
	}
	if len(st.unrestrictedAll) != 1 {
		t.Errorf("#1000 NOPASSWD: ALL missed: %v", st.unrestrictedAll)
	}
	if !st.usePTY {
		t.Errorf("tab-delimited @includedir not parsed: usePTY=%v", st.usePTY)
	}
}
