package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	docsFence       = regexp.MustCompile("(?s)```(?:sh|bash|powershell)[^\n]*\n(.*?)\n\\s*```")
	docsPlaceholder = regexp.MustCompile(`<[^>]*>`)
	docsWord        = regexp.MustCompile(`"[^"]*"|'[^']*'|\S+`)
	continuation    = regexp.MustCompile("[\\\\`]\n\\s*")
)

// Every lasa command shown in customer documentation must parse against the
// command tree: the command exists and takes those flags and arguments.
func TestDocumentedCommandsMatchTheCommandTree(t *testing.T) {
	pages, err := filepath.Glob("../../docs/customer/*.md")
	if err != nil || len(pages) == 0 {
		t.Fatal("no customer pages", err)
	}
	pages = append(pages, "../../README.md", "../../docs-site/src/content/docs/index.mdx")
	checked := 0
	for _, page := range pages {
		raw, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, block := range docsFence.FindAllStringSubmatch(string(raw), -1) {
			// Join shell line continuations before reading commands.
			for _, line := range strings.Split(continuation.ReplaceAllString(block[1], " "), "\n") {
				line, _, _ = strings.Cut(strings.TrimSpace(line), "  #")
				if i := strings.Index(line, " | lasa "); i >= 0 {
					line = line[i+3:]
				}
				line = strings.TrimPrefix(line, "sudo ")
				if !strings.HasPrefix(line, "lasa ") {
					continue
				}
				for _, stop := range []string{" || ", " | ", " && ", " > "} {
					line, _, _ = strings.Cut(line, stop)
				}
				line = docsPlaceholder.ReplaceAllString(line, "x")
				args := docsWord.FindAllString(line, -1)[1:]
				root := New(io.Discard, io.Discard)
				root.InitDefaultCompletionCmd()
				command, rest, err := root.Find(args)
				if err == nil {
					err = command.ParseFlags(rest)
				}
				if err == nil && command.Args != nil {
					err = command.Args(command, command.Flags().Args())
				}
				if err == nil && !command.Runnable() {
					err = errors.New("not a runnable command")
				}
				if err != nil {
					t.Errorf("%s: %q: %v", filepath.Base(page), line, err)
				}
				checked++
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d commands checked; the extraction is broken", checked)
	}
}
