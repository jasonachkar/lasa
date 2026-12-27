//go:build linux

package linux

import (
	"errors"
	"io/fs"
	"sync"
)

// Gaps wraps FS and remembers what could not be read in full: files and
// directories that refused access and listings cut at the caller's budget.
// Skipping them is not evidence that they hold nothing.
type Gaps struct {
	FS
	mu     sync.Mutex
	missed map[string]bool
}

func (g *Gaps) note(path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.missed == nil {
		g.missed = map[string]bool{}
	}
	g.missed[path] = true
}

func (g *Gaps) Read(path string) ([]byte, error) {
	b, err := g.FS.Read(path)
	if errors.Is(err, fs.ErrPermission) {
		g.note(path)
	}
	return b, err
}

func (g *Gaps) Names(path string, limit int) ([]string, bool, error) {
	names, truncated, err := g.FS.Names(path, limit)
	// A limit of one only asks whether the directory exists.
	if errors.Is(err, fs.ErrPermission) || truncated && limit > 1 {
		g.note(path)
	}
	return names, truncated, err
}

// Missed returns the paths, relative to the root, that were not fully read.
func (g *Gaps) Missed() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.missed))
	for p := range g.missed {
		out = append(out, p)
	}
	return out
}
