package darwin

import (
	"path"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// The result is a category, never the helper value. Git allows an entire
// command in this field. Do not log it, execute it or attach it to a fact.
const opaqueHelper = "unresolved"

func combineGitHelpers(a, b string) string {
	switch {
	case a == "store" || b == "store":
		return "store"
	case a == opaqueHelper || b == opaqueHelper:
		return opaqueHelper
	case b == "" || b == "none":
		return a
	case a == "" || a == "none" || a == b:
		return b
	default:
		return "multiple"
	}
}

func parseGitCredentialHelper(content string) string {
	// Empty entries reset earlier helpers in the same scope. A URL-specific
	// reset cannot rule out plaintext storage for other URLs.
	global, scoped := "none", "none"
	var current *string
	incomplete := false
	for raw := range strings.SplitSeq(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasSuffix(line, "\\") || strings.IndexByte(line, 0) >= 0 {
			return opaqueHelper
		}
		if line[0] == '[' {
			current = nil
			if !strings.HasSuffix(line, "]") {
				return opaqueHelper
			}
			section := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch {
			case section == "credential":
				current = &global
			case strings.HasPrefix(section, "credential ") || strings.HasPrefix(section, "credential.") || strings.HasPrefix(section, "credential\t"):
				current = &scoped
			case strings.HasPrefix(section, "include"):
				incomplete = true
			}
			continue
		}
		if current == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !strings.EqualFold(strings.TrimSpace(k), "helper") {
			continue
		}
		if !ok {
			return opaqueHelper
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "\"") {
			if len(v) < 2 || !strings.HasSuffix(v, "\"") {
				return opaqueHelper
			}
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
		if v == "" {
			if current == &global {
				global = "none"
			} else if scoped != "none" {
				incomplete = true
			}
			continue
		}
		if strings.ContainsAny(v, "\"'\\\x60$;&|<>") {
			*current = combineGitHelpers(*current, opaqueHelper)
			continue
		}
		name, _, _ := strings.Cut(v, " ")
		name, _, _ = strings.Cut(name, "\t")
		if path.IsAbs(name) && path.Base(name) == "git-credential-store" {
			name = "store"
		}
		if !domain.IsGitHelperClass(name) || name == "none" || name == "multiple" {
			name = opaqueHelper
		}
		*current = combineGitHelpers(*current, name)
	}
	result := combineGitHelpers(global, scoped)
	if incomplete && result != "store" {
		return opaqueHelper
	}
	return result
}
