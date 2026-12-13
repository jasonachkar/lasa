// Package fim implements LASA's strictly opt-in, bounded, read-only continuous
// File Integrity Monitor using native Linux inotify, plus baseline
// reconciliation, restart checkpoints, event-driven control reassessment mapping,
// and structured monitoring health reporting.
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

// TrustSource distinguishes the provenance of a file integrity baseline so a
// baseline generated after compromise is never confused with a trusted anchor.
type TrustSource string

const (
	TrustCurrentObserved      TrustSource = "current_observed"
	TrustLocalGenerated       TrustSource = "local_generated"
	TrustUserApproved         TrustSource = "user_approved"
	TrustIndependentReference TrustSource = "independent_reference"
	TrustPackageDeclared      TrustSource = "package_declared"
	TrustAuthenticatedPackage TrustSource = "authenticated_package"
	TrustRuntimeIntegrity     TrustSource = "runtime_integrity"
)

// Options configures a bounded inotify monitoring session.
type Options struct {
	Paths            []string
	Duration         time.Duration
	MaxWatches       int
	MaxEvents        int
	MaxPendingMoves  int           // bounded rename-cookie correlation table cap (default 256)
	Recursive        bool          // recursively watch subdirectories and dynamically watch new dirs
	SameDeviceOnly   bool          // do not cross mount boundaries when recursing
	CoalesceWindow   time.Duration // debounce/coalesce repeated events on the same path
	MoveExpireWindow time.Duration // timeout after which unmatched IN_MOVED_FROM dirs are pruned as out-of-scope (default 5s)
	CheckpointPath   string        // optional persistent checkpoint JSON for restart recovery
}

// Event records one filesystem integrity event with rename correlation and
// affected security-control reassessment targets.
type Event struct {
	Timestamp        time.Time `json:"timestamp"`
	Path             string    `json:"path"`
	Mask             uint32    `json:"mask"`
	Actions          []string  `json:"actions"`
	Cookie           uint32    `json:"cookie,omitempty"`
	RenamedFrom      string    `json:"renamed_from,omitempty"`
	CoalescedCount   int       `json:"coalesced_count,omitempty"`
	ImpactedDomains  []string  `json:"impacted_domains,omitempty"`
	ImpactedControls []string  `json:"impacted_controls,omitempty"`
}

// HealthReport exposes honest monitoring health; a running process with gaps,
// watch invalidations, watch limits hit, or lost events is NEVER reported as healthy.
type HealthReport struct {
	Healthy              bool      `json:"healthy"`
	UptimeSeconds        float64   `json:"uptime_seconds"`
	WatchedCount         int       `json:"watched_count"`
	ExpectedWatchCount   int       `json:"expected_watch_count"`
	ActiveSensors        []string  `json:"active_sensors"`
	UnsupportedSensors   []string  `json:"unsupported_sensors,omitempty"`
	EventCount           int       `json:"event_count"`
	KnownDroppedEvents   int       `json:"known_dropped_events"`
	KernelOverflowLost   bool      `json:"kernel_overflow_lost_unknown_count,omitempty"`
	QueueOverflow        bool      `json:"queue_overflow"`
	Backpressure         bool      `json:"backpressure"`
	InvalidatedWatches   int       `json:"invalidated_watches,omitempty"`
	CheckpointError      string    `json:"checkpoint_error,omitempty"`
	LastReconciliation   time.Time `json:"last_reconciliation,omitempty"`
	PriorCheckpointFound bool      `json:"prior_checkpoint_found,omitempty"`
	Limitations          []string  `json:"limitations,omitempty"`
}

// Summary captures the bounded monitoring window, events, health, and explicit gap/overflow state.
type Summary struct {
	Started               time.Time           `json:"started"`
	Completed             time.Time           `json:"completed"`
	WatchedPaths          []string            `json:"watched_paths"`
	WatchErrors           []string            `json:"watch_errors,omitempty"`
	Events                []Event             `json:"events"`
	EventCapHit           bool                `json:"event_cap_hit"`
	QueueOverflow         bool                `json:"queue_overflow"`
	GapDetected           bool                `json:"gap_detected"`
	GapReason             string              `json:"gap_reason,omitempty"`
	DynamicDirsAdded      int                 `json:"dynamic_dirs_added,omitempty"`
	OutOfScopePruned      int                 `json:"out_of_scope_pruned,omitempty"`
	InvalidatedWDs        int                 `json:"invalidated_wds,omitempty"`
	PendingMovesExhausted bool                `json:"pending_moves_exhausted,omitempty"`
	RootReplaced          bool                `json:"root_replaced,omitempty"`
	Reassessment          *ReassessmentResult `json:"reassessment,omitempty"`
	Health                *HealthReport       `json:"health,omitempty"`
}
