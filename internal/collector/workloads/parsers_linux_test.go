//go:build linux

package workloads

import (
	"os"
	"path/filepath"
	"testing"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestParseINISectionsInlineComments(t *testing.T) {
	secs := ParseINISections([]string{
		"[mysqld] # server block",
		"bind-address = 0.0.0.0 # allow remote",
		"skip-grant-tables ; bare flag",
		`password = "abc # def" # quoted hash kept`,
		"compact=foo#bar",
		"[auth.anonymous]",
		"enabled = true ; anonymous grafana",
		"; full line comment",
	}, "#;")
	if got := secs["mysqld"]["bind-address"]; got != "0.0.0.0" {
		t.Fatalf("bind-address: got %q, want 0.0.0.0", got)
	}
	if got := secs["mysqld"]["skip-grant-tables"]; got != "true" {
		t.Fatalf("skip-grant-tables: got %q, want true", got)
	}
	if got := secs["mysqld"]["password"]; got != "abc # def" {
		t.Fatalf("password: got %q, want 'abc # def'", got)
	}
	if got := secs["mysqld"]["compact"]; got != "foo#bar" {
		t.Fatalf("compact: got %q, want foo#bar", got)
	}
	if got := secs["auth.anonymous"]["enabled"]; got != "true" {
		t.Fatalf("enabled: got %q, want true", got)
	}
}

func TestParseNginxDirectivesQuotedDelimitersAndComments(t *testing.T) {
	dirs := ParseNginxDirectives([]string{
		`server { autoindex on; # trailing comment`,
		`  add_header Content-Security-Policy "default-src 'self'; script-src 'none'";`,
		`  return 200 "#ok;still-value";`,
		`}`,
	})
	if len(dirs["autoindex"]) != 1 || dirs["autoindex"][0][0] != "on" {
		t.Fatalf("autoindex: got %v", dirs["autoindex"])
	}
	if len(dirs["add_header"]) != 1 || len(dirs["add_header"][0]) != 2 || dirs["add_header"][0][1] != "default-src 'self'; script-src 'none'" {
		t.Fatalf("add_header: got %v", dirs["add_header"])
	}
	if len(dirs["script-src"]) != 0 {
		t.Fatalf("quoted semicolon leaked into directive map: %v", dirs["script-src"])
	}
	if len(dirs["return"]) != 1 || dirs["return"][0][1] != "#ok;still-value" {
		t.Fatalf("return: got %v", dirs["return"])
	}
}

func TestResolveIncludesSkipsNonConfigDropIns(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("etc/mysql/my.cnf", "!includedir /etc/mysql/conf.d\n")
	mustWrite("etc/mysql/conf.d/10-active.cnf", "[mysqld]\nbind-address = 127.0.0.1\n")
	mustWrite("etc/mysql/conf.d/20-old.cnf.bak", "[mysqld]\nbind-address = 0.0.0.0\n")
	mustWrite("etc/mysql/conf.d/.hidden.cnf", "[mysqld]\nskip-grant-tables\n")
	mustWrite("etc/mysql/conf.d/README", "bind-address = 0.0.0.0\n")

	doc, ok := ResolveIncludes(linux.FS{Root: root}, "etc/mysql/my.cnf", "mysql")
	if !ok {
		t.Fatal("expected ResolveIncludes ok")
	}
	if doc.Completeness.FilesRead != 2 {
		t.Fatalf("expected only my.cnf + 10-active.cnf (2 files), got %d", doc.Completeness.FilesRead)
	}
	secs := ParseINISections(doc.Lines, "#;")
	if got := secs["mysqld"]["bind-address"]; got != "127.0.0.1" {
		t.Fatalf("bind-address: got %q, want 127.0.0.1", got)
	}
	if secs["mysqld"]["skip-grant-tables"] != "" {
		t.Fatalf("hidden file leaked skip-grant-tables: %v", secs["mysqld"])
	}
}
