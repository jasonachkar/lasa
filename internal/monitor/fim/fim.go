// Package fim implements LASA's strictly opt-in, bounded, read-only continuous
// File Integrity Monitor using native Linux inotify.
//
// SECURITY INVARIANT: Never invoked during ordinary `lasa scan`. Only runs when
// explicitly requested by the operator via `lasa monitor fim`. Bounded watch
// count, bounded event queue, explicit overflow/gap reporting, clean shutdown.
package fim

import "time"

const (
	DefaultMaxWatches = 512
	DefaultMaxEvents  = 4096
)

// Options configures a bounded inotify monitoring session.
type Options struct {
	Paths      []string
	Duration   time.Duration
	MaxWatches int
	MaxEvents  int
}

// Event records one coalesced filesystem integrity event.
type Event struct {
	Timestamp time.Time `json:"timestamp"`
	Path      string    `json:"path"`
	Mask      uint32    `json:"mask"`
	Actions   []string  `json:"actions"`
}

// Summary captures the bounded monitoring window, events, and explicit gap/overflow state.
type Summary struct {
	Started       time.Time `json:"started"`
	Completed     time.Time `json:"completed"`
	WatchedPaths  []string  `json:"watched_paths"`
	WatchErrors   []string  `json:"watch_errors,omitempty"`
	Events        []Event   `json:"events"`
	EventCapHit   bool      `json:"event_cap_hit"`
	QueueOverflow bool      `json:"queue_overflow"`
	GapDetected   bool      `json:"gap_detected"`
	GapReason     string    `json:"gap_reason,omitempty"`
}
