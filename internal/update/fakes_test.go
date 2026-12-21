package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// fakeRunner is a pure in-memory CommandRunner double -- no real process
// execution, so it is portable and shared by detector_test.go (linux-only:
// detects apt/dpkg/rpm-based install methods) and the OS-neutral tests in
// coverage_security_test.go and updaters_test.go.
type fakeCall struct {
	name string
	args []string
}

type fakeRunner struct {
	paths     map[string]string
	responses map[string]CommandResult
	errors    map[string]error
	handler   func(name string, args []string) (CommandResult, error)
	calls     []fakeCall
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.paths != nil {
		if p, ok := f.paths[name]; ok {
			return p, nil
		}
	}
	if filepath.IsAbs(name) {
		return name, nil
	}
	return "", fmt.Errorf("not found: %s", name)
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, _ RunOptions) (CommandResult, error) {
	f.calls = append(f.calls, fakeCall{name: name, args: append([]string(nil), args...)})
	if f.handler != nil {
		return f.handler(name, args)
	}
	key := name + " " + strings.Join(args, " ")
	if err, ok := f.errors[key]; ok {
		return f.responses[key], err
	}
	if res, ok := f.responses[key]; ok {
		return res, nil
	}
	return CommandResult{ExitCode: 1}, fmt.Errorf("unexpected command: %s", key)
}

type fakeFileInfo struct {
	name string
	mode os.FileMode
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 100 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }
