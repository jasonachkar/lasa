package storage

import (
	"os"
	"path/filepath"
	"testing"
)

// Model an ancestor that changed after an earlier path check. No child may
// be created before the storage layer has opened and pinned its parent.
func TestPrivateParentCreationNeverTraversesAReplacedAncestor(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "exists"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "parent")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "parent", "exists", "child")
	if err := mkdirAllPrivateNoFollow(target); err == nil {
		t.Error("followed a new symlink through an existing child")
	}
	if _, err := os.Stat(filepath.Join(outside, "exists", "child")); !os.IsNotExist(err) {
		t.Error("wrote through a replaced parent")
	}
}
