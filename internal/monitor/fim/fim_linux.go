//go:build linux

package fim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Watch monitors opts.Paths via native Linux inotify with recursive directory
// coverage, dynamic subdirectory discovery, rename cookie correlation,
// mount-boundary awareness, watch invalidation/root replacement detection,
// event coalescing, persistent checkpoints, and explicit QueueOverflow/GapDetected
// reporting.
func Watch(ctx context.Context, opts Options) (Summary, error) {
	sum := Summary{
		Started: time.Now().UTC(),
		Events:  []Event{},
	}
	if len(opts.Paths) == 0 {
		return sum, errors.New("at least one path is required for FIM monitoring")
	}
	maxWatches := opts.MaxWatches
	if maxWatches <= 0 {
		maxWatches = DefaultMaxWatches
	}
	maxEvents := opts.MaxEvents
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}
	if opts.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Duration)
		defer cancel()
	}

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return sum, fmt.Errorf("inotify_init1: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()

	const watchMask = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF

	wdToPath := map[int32]string{}
	pathToWD := map[string]int32{}
	rootSet := map[string]bool{}
	expectedWatches := 0

	addWatch := func(p string) bool {
		clean := filepath.Clean(p)
		if _, exists := pathToWD[clean]; exists {
			return true
		}
		expectedWatches++
		if len(wdToPath) >= maxWatches {
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("watch limit (%d) reached; remaining paths omitted", maxWatches)
			return false
		}
		wd, werr := unix.InotifyAddWatch(fd, clean, watchMask)
		if werr != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, werr))
			return false
		}
		wd32 := int32(wd) // #nosec G115 -- inotify watch descriptors are small non-negative ints
		wdToPath[wd32] = clean
		pathToWD[clean] = wd32
		return true
	}

	addRecursive := func(rootPath string) {
		cleanRoot := filepath.Clean(rootPath)
		rootSet[cleanRoot] = true
		var rootSt unix.Stat_t
		if err := unix.Lstat(cleanRoot, &rootSt); err != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", cleanRoot, err))
			return
		}
		if !addWatch(cleanRoot) {
			return
		}
		if !opts.Recursive || (rootSt.Mode&unix.S_IFMT != unix.S_IFDIR) {
			return
		}
		// Bounded BFS directory traversal without following symlinks and honoring mount boundaries.
		queue := []string{cleanRoot}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			entries, rerr := os.ReadDir(cur)
			if rerr != nil {
				sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", cur, rerr))
				continue
			}
			for _, ent := range entries {
				if ent.Type()&os.ModeSymlink != 0 {
					continue
				}
				if !ent.IsDir() {
					continue
				}
				child := filepath.Join(cur, ent.Name())
				var cst unix.Stat_t
				if err := unix.Lstat(child, &cst); err != nil {
					continue
				}
				if opts.SameDeviceOnly && cst.Dev != rootSt.Dev {
					continue
				}
				if addWatch(child) {
					queue = append(queue, child)
				}
			}
		}
	}

	for _, raw := range opts.Paths {
		addRecursive(raw)
	}
	for p := range pathToWD {
		sum.WatchedPaths = append(sum.WatchedPaths, p)
	}
	sort.Strings(sum.WatchedPaths)
	if len(wdToPath) == 0 {
		sum.Completed = time.Now().UTC()
		return sum, fmt.Errorf("no paths could be watched (%v)", sum.WatchErrors)
	}

	pendingMoves := map[uint32]string{} // cookie -> source path
	buf := make([]byte, 32768)
	pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} // #nosec G115 -- valid open fd
	lostCount := 0

	for {
		if ctx.Err() != nil {
			break
		}
		nReady, perr := unix.Poll(pollFds, 100)
		if perr != nil {
			if errors.Is(perr, syscall.EINTR) {
				continue
			}
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("poll error: %v", perr)
			break
		}
		if nReady <= 0 {
			continue
		}
		n, rerr := unix.Read(fd, buf)
		if rerr != nil {
			if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EINTR) {
				continue
			}
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("inotify read error: %v", rerr)
			break
		}
		now := time.Now().UTC()
		off := 0
		for off+unix.SizeofInotifyEvent <= n {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			off += unix.SizeofInotifyEvent
			nameLen := int(ev.Len)
			if nameLen < 0 || off+nameLen > n {
				break
			}
			nameBytes := bytes.TrimRight(buf[off:off+nameLen], "\x00")
			off += nameLen

			if ev.Mask&unix.IN_Q_OVERFLOW != 0 {
				sum.QueueOverflow = true
				sum.GapDetected = true
				lostCount++
				sum.GapReason = "kernel inotify event queue overflowed (IN_Q_OVERFLOW); some filesystem events were lost; full baseline reconciliation required"
				continue
			}
			base := wdToPath[ev.Wd]
			if ev.Mask&unix.IN_IGNORED != 0 {
				sum.InvalidatedWDs++
				delete(wdToPath, ev.Wd)
				delete(pathToWD, base)
				if rootSet[base] {
					sum.RootReplaced = true
					sum.GapDetected = true
					sum.GapReason = fmt.Sprintf("monitored root %s watch was invalidated/removed", base)
				}
				continue
			}
			full := base
			if len(nameBytes) > 0 {
				full = filepath.Join(base, string(nameBytes))
			}

			// Detect root move/delete replacement.
			if (ev.Mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0) && rootSet[base] {
				sum.RootReplaced = true
				sum.GapDetected = true
				sum.GapReason = fmt.Sprintf("monitored root %s was deleted or moved; coverage interrupted", base)
			}

			// Dynamic subdirectory discovery when recursive watching is enabled.
			if opts.Recursive && (ev.Mask&unix.IN_ISDIR != 0) && (ev.Mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0) {
				if addWatch(full) {
					sum.DynamicDirsAdded++
					sum.WatchedPaths = append(sum.WatchedPaths, full)
				}
			}

			// Rename correlation via inotify cookie.
			renamedFrom := ""
			if ev.Cookie != 0 {
				if ev.Mask&unix.IN_MOVED_FROM != 0 {
					pendingMoves[ev.Cookie] = full
				} else if ev.Mask&unix.IN_MOVED_TO != 0 {
					if src, ok := pendingMoves[ev.Cookie]; ok {
						renamedFrom = src
						delete(pendingMoves, ev.Cookie)
					}
				}
			}

			// Bounded event queue + backpressure accounting.
			if len(sum.Events) >= maxEvents {
				sum.EventCapHit = true
				sum.GapDetected = true
				lostCount++
				if sum.GapReason == "" {
					sum.GapReason = fmt.Sprintf("bounded event cap (%d) reached; backpressure dropped events", maxEvents)
				}
				continue
			}

			// Optional event coalescing within opts.CoalesceWindow.
			if opts.CoalesceWindow > 0 && len(sum.Events) > 0 {
				last := &sum.Events[len(sum.Events)-1]
				if last.Path == full && now.Sub(last.Timestamp) <= opts.CoalesceWindow && renamedFrom == "" {
					last.Mask |= ev.Mask
					last.Actions = decodeMask(last.Mask)
					last.CoalescedCount++
					last.Timestamp = now
					continue
				}
			}

			domains, controls := MapPathToControls(full)
			sum.Events = append(sum.Events, Event{
				Timestamp:        now,
				Path:             full,
				Mask:             ev.Mask,
				Actions:          decodeMask(ev.Mask),
				Cookie:           ev.Cookie,
				RenamedFrom:      renamedFrom,
				CoalescedCount:   1,
				ImpactedDomains:  domains,
				ImpactedControls: controls,
			})
		}
	}

	sort.Strings(sum.WatchedPaths)
	sum.Completed = time.Now().UTC()
	sum.Health = buildHealthReport(&sum, expectedWatches, lostCount)

	if opts.CheckpointPath != "" {
		_ = SaveCheckpoint(opts.CheckpointPath, Checkpoint{
			Schema:       "lasa.fim-checkpoint/v1",
			Timestamp:    sum.Completed,
			WatchedPaths: sum.WatchedPaths,
			EventCount:   len(sum.Events),
			GapDetected:  sum.GapDetected,
			GapReason:    sum.GapReason,
		})
	}
	return sum, nil
}

func buildHealthReport(sum *Summary, expectedWatches, lostCount int) *HealthReport {
	h := &HealthReport{
		UptimeSeconds:      sum.Completed.Sub(sum.Started).Seconds(),
		WatchedCount:       len(sum.WatchedPaths),
		ExpectedWatchCount: expectedWatches,
		ActiveSensors:      []string{"linux-inotify"},
		EventCount:         len(sum.Events),
		LostEvents:         lostCount,
		QueueOverflow:      sum.QueueOverflow,
		Backpressure:       sum.EventCapHit,
	}
	if sum.GapDetected {
		h.Limitations = append(h.Limitations, sum.GapReason)
	}
	if len(sum.WatchErrors) > 0 {
		h.Limitations = append(h.Limitations, fmt.Sprintf("%d watch registration error(s)", len(sum.WatchErrors)))
	}
	// Never report healthy if any gap, overflow, backpressure, root replacement, or watch shortfall occurred!
	h.Healthy = !sum.GapDetected && !sum.QueueOverflow && !sum.EventCapHit && !sum.RootReplaced && len(sum.WatchErrors) == 0 && h.WatchedCount >= h.ExpectedWatchCount
	return h
}

func decodeMask(m uint32) []string {
	var out []string
	checks := []struct {
		bit  uint32
		name string
	}{
		{unix.IN_CREATE, "create"},
		{unix.IN_MODIFY, "modify"},
		{unix.IN_CLOSE_WRITE, "close_write"},
		{unix.IN_ATTRIB, "attrib"},
		{unix.IN_MOVED_FROM, "moved_from"},
		{unix.IN_MOVED_TO, "moved_to"},
		{unix.IN_DELETE, "delete"},
		{unix.IN_DELETE_SELF, "delete_self"},
		{unix.IN_MOVE_SELF, "move_self"},
	}
	for _, c := range checks {
		if m&c.bit != 0 {
			out = append(out, c.name)
		}
	}
	return out
}
