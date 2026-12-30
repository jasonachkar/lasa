//go:build linux

package workloads

import (
	"fmt"
	"path"
	"sort"
	"strings"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"gopkg.in/yaml.v3"
)

const (
	maxIncludeDepth = 5
	maxIncludeFiles = 64
	maxIncludeBytes = 2 << 20
)

// ParseCompleteness records include-resolution coverage so missing or
// inaccessible includes never silently masquerade as a complete config audit.
type ParseCompleteness struct {
	Complete             bool
	FilesRead            int
	TotalBytes           int
	MissingIncludes      []string
	InaccessibleIncludes []string
	CycleDetected        bool
	BudgetExceeded       bool
}

// ConfigDocument holds the ordered lines resolved across a primary config file
// and its genuine technology-specific include directives.
type ConfigDocument struct {
	PrimarySource string
	Lines         []string
	Completeness  ParseCompleteness
	redis         redisParser
	readErr       error
}

// ResolveIncludes parses actual include directives (nginx `include`, apache
// `Include`/`IncludeOptional`, mysql `!includedir`/`!include`, redis/mosquitto
// `include`, postgres `include`/`include_dir`) recursively with cycle, depth,
// file-count, and aggregate-byte bounds.
func ResolveIncludes(root linux.Reader, primaryRel string, style string) (ConfigDocument, bool) {
	doc := ConfigDocument{Completeness: ParseCompleteness{Complete: true}}
	if root == nil {
		doc.Completeness.Complete = false
		return doc, false
	}
	active := map[string]bool{}
	attempts := 0
	strictRedis := style == "redis" && (primaryRel == "etc/redis/redis.conf" || primaryRel == "etc/redis.conf")

	var walk func(rel string, depth int, optional bool) bool
	walk = func(rel string, depth int, optional bool) bool {
		clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
		if clean == "" || clean == "." {
			return false
		}
		attempts++
		if depth > maxIncludeDepth || attempts > maxIncludeFiles*2 {
			doc.Completeness.Complete = false
			doc.Completeness.BudgetExceeded = true
			return false
		}
		if active[clean] {
			doc.Completeness.Complete = false
			doc.Completeness.CycleDetected = true
			return false
		}
		if doc.Completeness.FilesRead >= maxIncludeFiles || doc.Completeness.TotalBytes >= maxIncludeBytes {
			doc.Completeness.Complete = false
			doc.Completeness.BudgetExceeded = true
			return false
		}
		raw, err := root.Read(clean)
		if err != nil {
			if !optional || depth == 0 {
				doc.readErr = err
			}
			if depth == 0 {
				return false
			}
			if !optional {
				doc.Completeness.Complete = false
				doc.Completeness.InaccessibleIncludes = append(doc.Completeness.InaccessibleIncludes, "/"+clean)
			}
			return false
		}
		if len(raw) > maxIncludeBytes-doc.Completeness.TotalBytes {
			doc.Completeness.Complete = false
			doc.Completeness.BudgetExceeded = true
			return false
		}
		active[clean] = true
		defer delete(active, clean)
		doc.Completeness.FilesRead++
		doc.Completeness.TotalBytes += len(raw)
		if doc.PrimarySource == "" {
			doc.PrimarySource = "/" + clean
		}

		parentDir := path.Dir(clean)
		for line := range strings.SplitSeq(string(raw), "\n") {
			if doc.Completeness.BudgetExceeded {
				break
			}
			if style == "redis" {
				trimmed := strings.TrimSpace(line)
				if len(trimmed) > 16384 || strings.IndexByte(trimmed, 0) >= 0 || strictRedis && (!redisIncludeAllowed(trimmed) || strings.HasPrefix(strings.ToLower(trimmed), "include_dir")) {
					doc.Completeness.Complete = false
					continue
				}
				doc.redis.add(trimmed)
			} else {
				doc.Lines = append(doc.Lines, line)
			}
			incTargets, isDir, opt := extractIncludeDirective(line, style, parentDir)
			for _, tgt := range incTargets {
				if isDir {
					names, more, derr := root.Names(tgt, 64)
					if more {
						doc.Completeness.BudgetExceeded = true
						doc.Completeness.Complete = false
						continue
					}
					if derr != nil {
						doc.readErr = derr
						if !opt {
							doc.Completeness.Complete = false
							doc.Completeness.InaccessibleIncludes = append(doc.Completeness.InaccessibleIncludes, "/"+tgt)
						}
						continue
					}
					sort.Strings(names)
					for _, n := range names {
						if doc.Completeness.BudgetExceeded {
							break
						}
						if skipIncludeDirEntry(style, n) {
							continue
						}
						walk(path.Join(tgt, n), depth+1, opt)
					}
				} else if strings.ContainsAny(tgt, "*?[") {
					dir := path.Dir(tgt)
					pat := path.Base(tgt)
					names, more, derr := root.Names(dir, 128)
					if more {
						doc.Completeness.BudgetExceeded = true
						doc.Completeness.Complete = false
						continue
					}
					if derr != nil {
						doc.readErr = derr
						if !opt {
							doc.Completeness.Complete = false
							doc.Completeness.MissingIncludes = append(doc.Completeness.MissingIncludes, "/"+tgt)
						}
						continue
					}
					sort.Strings(names)
					for _, n := range names {
						if doc.Completeness.BudgetExceeded {
							break
						}
						if ok, err := path.Match(pat, n); err != nil {
							doc.Completeness.Complete = false
							break
						} else if ok {
							walk(path.Join(dir, n), depth+1, opt)
						}
					}
				} else {
					walk(tgt, depth+1, opt)
				}
			}
		}
		return true
	}

	ok := walk(primaryRel, 0, false)
	return doc, ok
}

func extractIncludeDirective(line, style, parentDir string) (targets []string, isDir bool, optional bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
		return nil, false, false
	}
	resolveRel := func(arg string) string {
		arg = strings.Trim(arg, `"' ;`)
		if arg == "" {
			return ""
		}
		if strings.HasPrefix(arg, "/") {
			return strings.TrimPrefix(path.Clean(arg), "/")
		}
		return strings.TrimPrefix(path.Clean("/"+path.Join(parentDir, arg)), "/")
	}
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return nil, false, false
	}
	kw := strings.ToLower(fields[0])
	switch style {
	case "nginx":
		// Handle inline `http { include /etc/nginx/conf.d/*.conf; }` as well as standalone lines.
		for i := 0; i < len(fields)-1; i++ {
			if strings.ToLower(fields[i]) == "include" {
				if r := resolveRel(fields[i+1]); r != "" {
					targets = append(targets, r)
				}
			}
		}
		return targets, false, true
	case "apache":
		if kw == "include" || kw == "includeoptional" {
			return []string{resolveRel(fields[1])}, false, kw == "includeoptional"
		}
	case "mysql":
		if kw == "!includedir" {
			return []string{resolveRel(fields[1])}, true, true
		}
		if kw == "!include" {
			return []string{resolveRel(fields[1])}, false, false
		}
	case "redis", "mosquitto":
		if kw == "include" {
			return []string{resolveRel(fields[1])}, false, false
		}
		if kw == "include_dir" {
			return []string{resolveRel(fields[1])}, true, false
		}
	case "postgres":
		if kw == "include_dir" || kw == "include" || kw == "include_if_exists" {
			arg := strings.TrimSpace(strings.TrimPrefix(s, fields[0]))
			arg = strings.TrimLeft(arg, " =")
			return []string{resolveRel(arg)}, kw == "include_dir", kw == "include_if_exists"
		}
	}
	return nil, false, false
}

func skipIncludeDirEntry(style, name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch style {
	case "mysql":
		return !strings.HasSuffix(name, ".cnf")
	case "postgres", "mosquitto":
		return !strings.HasSuffix(name, ".conf")
	default:
		return false
	}
}

func stripInlineINIComment(s, commentChars string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if strings.IndexByte(commentChars, ch) >= 0 && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

// ParseINISections parses INI configuration files into section -> key -> lastValue
// (preserving section boundaries and last-assignment precedence, ignoring comments).
func ParseINISections(lines []string, commentChars string) map[string]map[string]string {
	out := map[string]map[string]string{"": {}}
	section := ""
	for _, raw := range lines {
		s := stripInlineINIComment(strings.TrimSpace(raw), commentChars)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "[") && strings.Contains(s, "]") {
			end := strings.IndexByte(s, ']')
			section = strings.ToLower(strings.TrimSpace(s[1:end]))
			if out[section] == nil {
				out[section] = map[string]string{}
			}
			continue
		}
		if k, v, ok := strings.Cut(s, "="); ok {
			key := strings.ToLower(strings.TrimSpace(k))
			val := strings.Trim(strings.TrimSpace(v), `"'`)
			out[section][key] = val
		} else {
			// Bare boolean INI flag (e.g., skip-grant-tables in MySQL [mysqld])
			key := strings.ToLower(strings.Fields(s)[0])
			out[section][key] = "true"
		}
	}
	return out
}

// ParseNginxDirectives extracts directive -> all token lists across nginx config
// lines (ignoring unquoted comments and honoring block-embedded directives).
func ParseNginxDirectives(lines []string) map[string][][]string {
	out := map[string][][]string{}
	var stmt []string
	var tok strings.Builder
	hasTok := false
	var quote byte

	flushTok := func() {
		if hasTok {
			stmt = append(stmt, strings.ToLower(tok.String()))
			tok.Reset()
			hasTok = false
		}
	}
	flushStmt := func() {
		flushTok()
		if len(stmt) >= 2 {
			out[stmt[0]] = append(out[stmt[0]], stmt[1:])
		}
		stmt = nil
	}

	for _, raw := range lines {
		for i := 0; i < len(raw); i++ {
			ch := raw[i]
			if quote != 0 {
				if ch == '\\' && quote == '"' && i+1 < len(raw) {
					tok.WriteByte(raw[i+1])
					i++
					continue
				}
				if ch == quote {
					quote = 0
					continue
				}
				tok.WriteByte(ch)
				continue
			}
			switch ch {
			case '#':
				i = len(raw)
			case '"', '\'':
				quote = ch
				hasTok = true
			case '{', '}', ';':
				flushStmt()
			case ' ', '\t', '\r':
				flushTok()
			default:
				tok.WriteByte(ch)
				hasTok = true
			}
		}
		if quote == 0 {
			flushTok()
		} else {
			tok.WriteByte(' ')
		}
	}
	flushStmt()
	return out
}

// ParseBoundedYAML strictly parses a YAML configuration document up to 1 MiB.
func ParseBoundedYAML(raw []byte) (map[string]any, error) {
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("YAML config exceeds 1 MiB cap")
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

// yamlGet navigates nested YAML maps safely by dotted path (e.g. "security.authorization").
func yamlGet(doc map[string]any, dotted string) (any, bool) {
	if v, ok := doc[dotted]; ok {
		return v, true
	}
	cur := any(doc)
	for _, seg := range strings.Split(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		nxt, ok := m[seg]
		if !ok {
			return nil, false
		}
		cur = nxt
	}
	return cur, true
}

// stripBINDComments removes //, #, and /* ... */ comments outside quoted strings.
func stripBINDComments(raw string) string {
	var out strings.Builder
	var quote byte
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(raw) {
				out.WriteByte(ch)
				i++
				out.WriteByte(raw[i])
				continue
			}
			if ch == quote {
				quote = 0
			}
			out.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			out.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(raw) && raw[i+1] == '/' {
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			if i < len(raw) {
				out.WriteByte('\n')
			}
			continue
		}
		if ch == '#' {
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			if i < len(raw) {
				out.WriteByte('\n')
			}
			continue
		}
		if ch == '/' && i+1 < len(raw) && raw[i+1] == '*' {
			i += 2
			for i+1 < len(raw) && !(raw[i] == '*' && raw[i+1] == '/') {
				if raw[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			i++
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

// bindOptionHasAny reports whether any `directive { ... }` block contains the
// standalone ACL token `any` (ignoring other directives such as allow-query).
func bindOptionHasAny(raw, directive string) bool {
	cleaned := strings.ToLower(stripBINDComments(raw))
	dir := strings.ToLower(directive)
	search := 0
	for search < len(cleaned) {
		idx := strings.Index(cleaned[search:], dir)
		if idx < 0 {
			return false
		}
		pos := search + idx
		end := pos + len(dir)
		search = end
		if pos > 0 {
			prev := cleaned[pos-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || prev == '-' || prev == '_' {
				continue
			}
		}
		i := end
		for i < len(cleaned) && (cleaned[i] == ' ' || cleaned[i] == '\t' || cleaned[i] == '\r' || cleaned[i] == '\n') {
			i++
		}
		if i >= len(cleaned) || cleaned[i] != '{' {
			continue
		}
		braceClose := strings.IndexByte(cleaned[i+1:], '}')
		if braceClose < 0 {
			continue
		}
		body := cleaned[i+1 : i+1+braceClose]
		for _, tok := range strings.FieldsFunc(body, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ';'
		}) {
			if tok == "any" {
				return true
			}
		}
	}
	return false
}

// parseSambaPosture evaluates Samba INI sections without substring false positives
// (e.g., share names like [account1] or paths containing "lanman").
func parseSambaPosture(raw string) (guestOK, legacySMB1 bool) {
	secs := ParseINISections(strings.Split(raw, "\n"), "#;")
	isYes := func(v string) bool {
		lv := strings.ToLower(strings.TrimSpace(v))
		return lv == "yes" || lv == "true" || lv == "1"
	}
	for _, sec := range secs {
		if isYes(sec["guest ok"]) || isYes(sec["public"]) {
			guestOK = true
		}
		if isYes(sec["lanman auth"]) || isYes(sec["client lanman auth"]) {
			legacySMB1 = true
		}
		for k, v := range sec {
			if !strings.Contains(k, "protocol") {
				continue
			}
			for _, tok := range strings.Fields(strings.ToLower(v)) {
				if tok == "nt1" || tok == "lanman1" || tok == "lanman2" {
					legacySMB1 = true
				}
			}
		}
	}
	return guestOK, legacySMB1
}

// parsePostfixPosture evaluates Postfix main.cf directives (full-line # comments,
// last assignment wins per parameter).
func parsePostfixPosture(raw string) (tlsDisabled, openRelay bool) {
	kv := map[string]string{}
	for _, line := range strings.Split(stripComments(raw, "#"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
	}
	tlsDisabled = kv["smtpd_tls_security_level"] == "none"
	for _, tok := range strings.FieldsFunc(kv["mynetworks"], func(r rune) bool {
		return r == ' ' || r == '\t' || r == ','
	}) {
		if tok == "0.0.0.0/0" {
			openRelay = true
			break
		}
	}
	return tlsDisabled, openRelay
}

// hasWildcardRWExport reports whether any NFS export grants read-write access
// to the wildcard host `*` (regardless of option ordering inside parentheses).
func hasWildcardRWExport(raw string) bool {
	for _, line := range strings.Split(stripComments(raw, "#"), "\n") {
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) < 2 {
			continue
		}
		for _, spec := range fields[1:] {
			if !strings.HasPrefix(spec, "*(") {
				continue
			}
			opts := strings.TrimSuffix(spec[2:], ")")
			for _, opt := range strings.Split(opts, ",") {
				if strings.TrimSpace(opt) == "rw" {
					return true
				}
			}
		}
	}
	return false
}

// kvAnyEquals reports whether any `key = value` line matches key/value
// case-insensitively regardless of whitespace around `=`.
func kvAnyEquals(raw, commentChars, key, want string) bool {
	wantKey := strings.ToLower(key)
	wantVal := strings.ToLower(want)
	for _, line := range strings.Split(raw, "\n") {
		s := stripInlineINIComment(strings.TrimSpace(line), commentChars)
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(k)) == wantKey &&
			strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`)) == wantVal {
			return true
		}
	}
	return false
}
