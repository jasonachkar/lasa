//go:build !linux && !darwin && !windows

package storage

import (
	"fmt"
	"os"
)

type State struct{}

func Atomic(string, []byte) error {
	return fmt.Errorf("HOST_UNSUPPORTED: private atomic storage is not supported on this OS")
}
func Read(string, int64) ([]byte, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED: private storage is not supported on this OS")
}
func OpenState(string) (*State, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED: private state storage is not supported on this OS")
}
func OpenExistingState(string) (*State, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED: private state storage is not supported on this OS")
}
func Prune(string, int) ([]string, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED: private state storage is not supported on this OS")
}
func (*State) Close() error                           { return nil }
func (*State) WriteSnapshot(string, []byte) error     { return fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) Lock() (*os.File, error)                { return nil, fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) LockExclusive() error                   { return fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) Unlock() error                          { return nil }
func (*State) AtomicFile(string, []byte) error        { return fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) ReadFile(string, int64) ([]byte, error) { return nil, fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) ReadPrivateFile(string, int64, PrivateFilePolicy) ([]byte, error) {
	return nil, fmt.Errorf("HOST_UNSUPPORTED")
}
func (*State) CreateExclusiveFile(string, []byte, uint32) error {
	return fmt.Errorf("HOST_UNSUPPORTED")
}
func (*State) UnlinkRegularFile(string) error       { return fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) FileExists(string) (bool, error)      { return false, fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) Prune(int) ([]string, error)          { return nil, fmt.Errorf("HOST_UNSUPPORTED") }
func (*State) Latest(int64) (string, []byte, error) { return "", nil, fmt.Errorf("HOST_UNSUPPORTED") }
