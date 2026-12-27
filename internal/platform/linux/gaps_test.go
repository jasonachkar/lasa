//go:build linux

package linux

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestGapsRecordsRefusedAndTruncatedReadsOnly(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"open", "closed"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"a", "b", "c"} {
			if err := os.WriteFile(filepath.Join(root, dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	g := &Gaps{FS: FS{Root: root}}
	_, _, _ = g.Names("open", 8)
	_, _, _ = g.Names("open", 1) // existence check
	_, _ = g.Read("open/missing")
	if got := g.Missed(); len(got) != 0 {
		t.Fatalf("complete and absent reads recorded: %v", got)
	}
	_, _, _ = g.Names("open", 2)
	want := []string{"open"}
	if os.Geteuid() != 0 {
		if err := os.Chmod(filepath.Join(root, "closed"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "closed"), 0o700) })
		_, _, _ = g.Names("closed", 8)
		want = append(want, "closed")
	}
	got := g.Missed()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("missed %v, want %v", got, want)
	}
}
