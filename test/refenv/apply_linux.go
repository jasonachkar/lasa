package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
)

func apply() (int, []string) {
	lines := map[string][]string{}
	var order []string
	for _, it := range controlspec.LinuxV4 {
		if it.SourceKind != controlspec.LinuxConfigKV && it.SourceKind != controlspec.LinuxConfigPresence {
			continue
		}
		if _, seen := lines[it.Path]; !seen {
			order = append(order, it.Path)
		}
		lines[it.Path] = append(lines[it.Path], directive(it))
	}
	applied := 0
	var failed []string
	for _, rel := range order {
		if err := write(rel, lines[rel]); err != nil {
			failed = append(failed, rel+": "+err.Error())
			continue
		}
		applied += len(lines[rel])
	}
	return applied, failed
}

func directive(it controlspec.V4Item) string {
	value := compliant(it)
	if it.SourceKind == controlspec.LinuxConfigPresence {
		value = "reference-only"
	}
	switch {
	case it.Path == "etc/sudoers":
		switch value {
		case "1", "true", "yes":
			return "Defaults " + it.Target
		case "0", "false", "no":
			return "Defaults !" + it.Target
		}
		return "Defaults " + it.Target + "=" + value
	case strings.HasPrefix(it.Path, "etc/apt/"):
		return it.Target + ` "` + value + `";`
	case strings.HasPrefix(it.Path, "etc/systemd/"), strings.HasSuffix(it.Path, ".cnf"),
		strings.HasSuffix(it.Path, "custom.conf"), strings.HasSuffix(it.Path, "auditd.conf"):
		return it.Target + " = " + value
	case strings.HasPrefix(it.Path, "etc/nginx/"):
		return it.Target + " " + value + ";"
	}
	return it.Target + " " + value
}

// write puts the hardened directives where each format gives them precedence:
// first for OpenSSH, last everywhere else.
func write(rel string, directives []string) error {
	path := filepath.Join("/", rel)
	old, err := os.ReadFile(path) // #nosec G304 -- catalog constant
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	block := strings.Join(directives, "\n") + "\n"
	if strings.HasSuffix(rel, "smb.conf") {
		block = "[global]\n" + block
	}
	text := string(old) + "\n" + block
	if strings.HasPrefix(rel, "etc/ssh/") {
		text = block + string(old)
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	} else if rel == "etc/sudoers" {
		mode = 0o440
	}
	return os.WriteFile(path, []byte(text), mode)
}
