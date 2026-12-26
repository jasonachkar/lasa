//go:build linux

package sudo

import "testing"

func FuzzSudoersParser(f *testing.F) {
	f.Add("Defaults use_pty\nroot ALL=(ALL) NOPASSWD: ALL\n#includedir /etc/sudoers.d\n")
	f.Add("Defaults !authenticate,env_keep += LD_PRELOAD\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		root := memReader{
			files: map[string]string{
				"etc/sudoers":        text,
				"etc/sudoers.d/fuzz": text,
			},
			dirs: map[string][]string{
				"etc/sudoers.d": {"fuzz"},
			},
		}
		st := &sudoPolicyState{visited: map[string]bool{}}
		parseSudoers(root, "etc/sudoers", text, 0, st)
		parseSudoDefaults(text, st)
	})
}
