//go:build linux

package ssh

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
	dirs  map[string][]string
}

func (m memReader) Read(p string) ([]byte, error) {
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

func TestSSHCollectorIncludePrecedenceAndWeakCrypto(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/ssh/sshd_config":               "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\nCiphers aes128-cbc,chacha20-poly1305@openssh.com\nAllowGroups ops\n",
			"etc/ssh/sshd_config.d/01-sec.conf": "PermitRootLogin no\nMaxAuthTries 3\nX11Forwarding no\n",
		},
		dirs: map[string][]string{
			"etc/ssh/sshd_config.d": {"01-sec.conf"},
			"etc/ssh":               {"sshd_config", "ssh_host_ed25519_key"},
		},
	}
	stat := func(path string) (uint32, uint32, uint32, error) {
		if path == "/etc/ssh/ssh_host_ed25519_key" {
			return 0o644, 0, 0, nil // world-readable host private key -> unsafe!
		}
		return 0o600, 0, 0, nil
	}
	b := (Collector{Root: root, Stat: stat, Processes: []domain.Process{{Name: "sshd"}}, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	seenIDs := map[string]string{}
	for _, o := range b.Observations {
		if prevKey, dup := seenIDs[o.ID]; dup {
			t.Fatalf("duplicate observation ID %q for keys %q and %q", o.ID, prevKey, o.Key)
		}
		seenIDs[o.ID] = o.Key
		obs[o.Key] = o
	}
	// First-match-wins: Include appeared BEFORE PermitRootLogin yes, so PermitRootLogin must be "no"!
	if obs["ssh.permit_root_login"].Value != "no" {
		t.Fatalf("expected PermitRootLogin=no via Include precedence, got %+v", obs["ssh.permit_root_login"])
	}
	if obs["ssh.weak_crypto_count"].Value != "1" {
		t.Fatalf("expected 1 weak cipher (aes128-cbc), got %+v", obs["ssh.weak_crypto_count"])
	}
	if obs["ssh.unsafe_file_perms"].Value != "1" {
		t.Fatalf("expected 1 unsafe host key perm, got %+v", obs["ssh.unsafe_file_perms"])
	}
}

func TestSSHCollectorNotInstalled(t *testing.T) {
	root := memReader{dirs: map[string][]string{"etc": {"passwd"}}}
	b := (Collector{Root: root, HostID: "h1"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "ssh.installed" && o.Value != "false" {
			t.Fatalf("expected ssh.installed=false, got %+v", o)
		}
	}
}

func TestCollectDeepExtensionsBlankAuthorizedKeysCommand(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/ssh/ssh_config": "StrictHostKeyChecking no\n",
		},
	}
	var b domain.Batch
	(Collector{Root: root, HostID: "h1"}).collectDeepExtensions(&b, map[string]string{
		"authorizedkeyscommand": "   ",
	}, func(string) (uint32, uint32, uint32, error) {
		return 0o600, 0, 0, nil
	}, "/etc/ssh/sshd_config", time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC))
	foundClient := false
	for _, o := range b.Observations {
		if o.Key == "ssh.client_weak_trust_count" && o.Value == "1" {
			foundClient = true
		}
	}
	if !foundClient {
		t.Fatalf("expected ssh.client_weak_trust_count=1 after blank AuthorizedKeysCommand, got %+v", b.Observations)
	}
}

func TestSSHIncludeTraversalAndWeakCryptoTokens(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/passwd": "PermitRootLogin yes\n",
		},
	}
	opts := map[string]string{}
	matchCount := 0
	expandSSHInclude(root, "/etc/ssh/../passwd", 1, map[string]bool{}, opts, &matchCount)
	expandSSHInclude(root, "../../etc/passwd", 1, map[string]bool{}, opts, &matchCount)
	if _, leaked := opts["permitrootlogin"]; leaked {
		t.Fatalf("expandSSHInclude traversed outside etc/ssh/: %+v", opts)
	}

	got := detectWeakSSHCrypto("+aes128-cbc,-3des-cbc,none-custom,^none", "hmac-sha1,-hmac-md5", "")
	if len(got) != 3 || got[0] != "cipher:aes128-cbc" || got[1] != "cipher:none" || got[2] != "mac:hmac-sha1" {
		t.Fatalf("detectWeakSSHCrypto = %v, want [cipher:aes128-cbc cipher:none mac:hmac-sha1]", got)
	}
}

func TestSSHInlineCommentsKeyEqRemovalListAndDuration(t *testing.T) {
	opts := map[string]string{}
	matchCount := 0
	parseSSHDConfig(memReader{}, "etc/ssh/sshd_config", "PermitRootLogin no # hardened\nPasswordAuthentication=no # strict\nBanner \"/etc/#banner\"\n", 0, map[string]bool{}, opts, &matchCount)
	if opts["permitrootlogin"] != "no" {
		t.Errorf("permitrootlogin = %q, want \"no\"", opts["permitrootlogin"])
	}
	if opts["passwordauthentication"] != "no" {
		t.Errorf("passwordauthentication = %q, want \"no\"", opts["passwordauthentication"])
	}
	if opts["banner"] != "/etc/#banner" {
		t.Errorf("banner = %q, want \"/etc/#banner\"", opts["banner"])
	}

	if got := detectWeakSSHCrypto("-aes128-cbc,aes256-cbc", "-hmac-sha1,hmac-md5", ""); len(got) != 0 {
		t.Errorf("leading - removal list reported weak crypto: %v", got)
	}

	for _, tc := range []struct{ in, want string }{
		{"1m30s", "90"},
		{"1d", "86400"},
		{"1w", "604800"},
		{"2m", "120"},
		{"60", "60"},
		{"invalid", "invalid"},
	} {
		if got := parseSSHSeconds(tc.in); got != tc.want {
			t.Errorf("parseSSHSeconds(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
