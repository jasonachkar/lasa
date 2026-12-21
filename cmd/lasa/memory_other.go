//go:build !linux

package main

// applyMemoryLimit is a no-op outside Linux cgroup environments; callers may
// still configure GOMEMLIMIT explicitly via the Go runtime environment.
func applyMemoryLimit() {}
