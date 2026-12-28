//go:build linux

package ssh

import "testing"

func FuzzSSHDConfigParser(f *testing.F) {
	f.Add("PermitRootLogin yes\nInclude /etc/ssh/sshd_config.d/*.conf\nMatch User admin\nPasswordAuthentication yes\n")
	f.Add("Ciphers aes128-cbc,chacha20-poly1305@openssh.com\nMaxAuthTries 3\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		root := memReader{
			files: map[string]string{
				"etc/ssh/sshd_config":             text,
				"etc/ssh/sshd_config.d/fuzz.conf": text,
			},
			dirs: map[string][]string{
				"etc/ssh":               {"sshd_config", "sshd_config.d"},
				"etc/ssh/sshd_config.d": {"fuzz.conf"},
			},
		}
		opts := map[string]string{}
		matchCount := 0
		parseSSHDConfig(root, "etc/ssh/sshd_config", text, 0, map[string]bool{}, opts, &matchCount)
		_ = parseSSHSeconds(text)
	})
}
