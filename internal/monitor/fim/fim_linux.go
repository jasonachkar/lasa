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
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	maxPendingMoves   = 256
	moveCookieTimeout = 5 * time.Second
)

type pendingMove struct {
	path  string
	isDir bool
	at    time.Time
}

type watchMeta struct {
	dev uint64
	ino uint64
}

// Watch monitors opts.Paths via native Linux inotify with recursive directory
// coverage, dynamic subtree discovery on create or moved-in populated
// directories, watch-path updates on moves, bounded rename-cookie correlation,
// mount-boundary checks, startup checkpoint restoration, atomic checkpoint
// persistence, and honest health/loss reporting.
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
	maxPending := opts.MaxPendingMoves
	if maxPending <= 0 {
		maxPending = maxPendingMoves
	}
	if opts.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Duration)
		defer cancel()
	}

	priorCheckpointFound := false
	if opts.CheckpointPath != "" {
		if prevCP, err := LoadCheckpoint(opts.CheckpointPath); err == nil {
			priorCheckpointFound = true
			if prevCP.GapDetected {
				sum.GapDetected = true
				sum.GapReason = "prior monitoring checkpoint recorded coverage gap: " + prevCP.GapReason
			}
		}
	}

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return sum, fmt.Errorf("inotify_init1: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()

	const watchMask = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_DONT_FOLLOW

	wdToPath := map[int32]string{}
	pathToWD := map[string]int32{}
	wdMeta := map[int32]watchMeta{}
	suspendedWDs := map[int32]uint32{} // wd -> move cookie while directory move destination is unresolved
	rootSet := map[string]bool{}
	cleanRoots := make([]string, 0, len(opts.Paths))
	rootDevs := map[string]uint64{}
	expectedWatches := 0

	dropWatchSubtree := func(prefixPath string) int {
		oldPrefix := prefixPath + string(os.PathSeparator)
		var toDrop []int32
		for wd, wp := range wdToPath {
			if wp == prefixPath || strings.HasPrefix(wp, oldPrefix) {
				toDrop = append(toDrop, wd)
			}
		}
		for _, wd := range toDrop {
			wp := wdToPath[wd]
			_, _ = unix.InotifyRmWatch(fd, uint32(wd)) // #nosec G115 -- valid watch descriptor
			delete(wdToPath, wd)
			delete(pathToWD, wp)
			delete(wdMeta, wd)
			delete(suspendedWDs, wd)
			sum.OutOfScopePruned++
		}
		return len(toDrop)
	}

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
		var st unix.Stat_t
		if err := unix.Lstat(clean, &st); err != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, err))
			sum.GapDetected = true
			if sum.GapReason == "" {
				sum.GapReason = fmt.Sprintf("watch coverage uncertain: lstat failed on %s", clean)
			}
			return false
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: symlink not watched", clean))
			return false
		}
		wd, werr := unix.InotifyAddWatch(fd, clean, watchMask)
		if werr != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, werr))
			sum.GapDetected = true
			if sum.GapReason == "" {
				sum.GapReason = fmt.Sprintf("watch coverage uncertain: inotify_add_watch failed on %s", clean)
			}
			return false
		}
		wd32 := int32(wd) // #nosec G115 -- inotify watch descriptors are small non-negative ints
		wdToPath[wd32] = clean
		pathToWD[clean] = wd32
		wdMeta[wd32] = watchMeta{dev: uint64(st.Dev), ino: st.Ino}
		return true
	}

	// addSubtree recursively registers watches on dirPath and all non-symlink
	// descendants (used both on startup and when populated directories move into scope).
	addSubtree := func(dirPath string, anchorDev uint64, dynamic bool) int {
		cleanRoot := filepath.Clean(dirPath)
		var rootSt unix.Stat_t
		if err := unix.Lstat(cleanRoot, &rootSt); err != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", cleanRoot, err))
			return 0
		}
		if opts.SameDeviceOnly && anchorDev != 0 && uint64(rootSt.Dev) != anchorDev {
			return 0
		}
		added := 0
		if addWatch(cleanRoot) {
			if dynamic {
				added++
			}
		} else {
			return 0
		}
		if !opts.Recursive || (rootSt.Mode&unix.S_IFMT != unix.S_IFDIR) {
			return added
		}
		dev := anchorDev
		if dev == 0 {
			dev = uint64(rootSt.Dev)
		}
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
				if ent.Type()&os.ModeSymlink != 0 || !ent.IsDir() {
					continue
				}
				child := filepath.Join(cur, ent.Name())
				var cst unix.Stat_t
				if err := unix.Lstat(child, &cst); err != nil {
					continue
				}
				if opts.SameDeviceOnly && uint64(cst.Dev) != dev {
					continue
				}
				if addWatch(child) {
					if dynamic {
						added++
					}
					queue = append(queue, child)
				}
			}
		}
		return added
	}

	rootDevFor := func(p string) uint64 {
		for r, d := range rootDevs {
			if p == r || strings.HasPrefix(p, r+string(os.PathSeparator)) {
				return d
			}
		}
		return 0
	}

	for _, raw := range opts.Paths {
		clean := filepath.Clean(raw)
		rootSet[clean] = true
		cleanRoots = append(cleanRoots, clean)
		var st unix.Stat_t
		if err := unix.Lstat(clean, &st); err == nil {
			rootDevs[clean] = uint64(st.Dev)
		}
		addSubtree(clean, rootDevs[clean], false)
	}
	if len(wdToPath) == 0 {
		sum.Completed = time.Now().UTC()
		return sum, fmt.Errorf("no paths could be watched (%v)", sum.WatchErrors)
	}

	pendingMoves := map[uint32]pendingMove{}
	buf := make([]byte, 32768)
	pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} // #nosec G115 -- valid open fd
	knownDropped := 0

	moveExpire := opts.MoveExpireWindow
	if moveExpire <= 0 {
		moveExpire = moveCookieTimeout
	}
	pruneExpiredMoves := func(now time.Time) {
		for ck, pm := range pendingMoves {
			if now.Sub(pm.at) > moveExpire {
				delete(pendingMoves, ck)
				if pm.isDir {
					// Directory moved outside all monitored roots: remove its watch and
					// all watched descendants so LASA stops monitoring out-of-scope paths!
					dropWatchSubtree(pm.path)
				}
			}
		}
	}

	for {
		if ctx.Err() != nil {
			break
		}
		pruneExpiredMoves(time.Now().UTC())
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
		pruneExpiredMoves(now)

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
				sum.GapReason = "kernel inotify event queue overflowed (IN_Q_OVERFLOW); exact number of lost events is unknown; reconciliation required"
				continue
			}
			base, wdKnown := wdToPath[ev.Wd]
			if ev.Mask&unix.IN_IGNORED != 0 {
				if wdKnown {
					sum.InvalidatedWDs++
					delete(wdToPath, ev.Wd)
					if curWD, exists := pathToWD[base]; exists && curWD == ev.Wd {
						delete(pathToWD, base)
					}
					delete(wdMeta, ev.Wd)
					delete(suspendedWDs, ev.Wd)
					sum.GapDetected = true
					if rootSet[base] {
						sum.RootReplaced = true
						sum.GapReason = fmt.Sprintf("monitored root %s watch was invalidated/removed", base)
					} else if sum.GapReason == "" {
						sum.GapReason = fmt.Sprintf("watch invalidated on %s; reconciliation recommended", base)
					}
				}
				continue
			}
			if !wdKnown {
				// Event from a pruned out-of-scope watch descriptor; never emit!
				continue
			}
			// Suppress events on directory watches suspended by an unresolved IN_MOVED_FROM
			// (prevents moved-out directory trees from emitting ghost events under old in-scope paths!).
			if _, suspended := suspendedWDs[ev.Wd]; suspended {
				continue
			}
			full := base
			if len(nameBytes) > 0 {
				full = filepath.Join(base, string(nameBytes))
			}

			if (ev.Mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0) && rootSet[base] {
				sum.RootReplaced = true
				sum.GapDetected = true
				sum.GapReason = fmt.Sprintf("monitored root %s was deleted or moved; coverage interrupted", base)
				dropWatchSubtree(base)
				continue
			} else if ev.Mask&unix.IN_MOVE_SELF != 0 {
				// Validate current path identity (dev, ino) after non-root directory move!
				meta := wdMeta[ev.Wd]
				var curSt unix.Stat_t
				if lerr := unix.Lstat(base, &curSt); lerr != nil || uint64(curSt.Dev) != meta.dev || curSt.Ino != meta.ino {
					// Directory is no longer at its recorded path with original identity:
					// stop emitting under stale path immediately and mark coverage gap!
					sum.GapDetected = true
					if sum.GapReason == "" {
						sum.GapReason = fmt.Sprintf("watched directory %s moved or replaced (identity mismatch); watch pruned", base)
					}
					dropWatchSubtree(base)
					continue
				}
			}

			// Rename correlation via inotify cookie + directory watch path remapping!
			renamedFrom := ""
			if ev.Cookie != 0 {
				if ev.Mask&unix.IN_MOVED_FROM != 0 {
					isDirMove := ev.Mask&unix.IN_ISDIR != 0
					if isDirMove {
						// Immediately suspend watches on the moving directory subtree so
						// moved-out trees cannot emit events under stale in-scope paths!
						oldPrefix := full + string(os.PathSeparator)
						for wd, wp := range wdToPath {
							if wp == full || strings.HasPrefix(wp, oldPrefix) {
								suspendedWDs[wd] = ev.Cookie
							}
						}
					}
					if len(pendingMoves) >= maxPending {
						pruneExpiredMoves(now)
					}
					if len(pendingMoves) < maxPending {
						pendingMoves[ev.Cookie] = pendingMove{path: full, isDir: isDirMove, at: now}
					} else {
						sum.PendingMovesExhausted = true
						sum.GapDetected = true
						sum.GapReason = fmt.Sprintf("pending rename-cookie table exhausted (%d entries); watch scope and rename correlation uncertain", maxPending)
						if isDirMove {
							// Conservatively prune suspended directory subtree when rename cannot be tracked!
							dropWatchSubtree(full)
						}
					}
				} else if ev.Mask&unix.IN_MOVED_TO != 0 {
					if pm, ok := pendingMoves[ev.Cookie]; ok {
						renamedFrom = pm.path
						delete(pendingMoves, ev.Cookie)
						if pm.isDir {
							// Validate destination stays within authorized roots and matches watched (dev, ino)!
							if !IsWithinAuthorizedRoots(full, cleanRoots) {
								dropWatchSubtree(pm.path)
								continue
							}
							oldPrefix := pm.path + string(os.PathSeparator)
							var remapErr bool
							for wd, wp := range wdToPath {
								var newPath string
								if wp == pm.path {
									newPath = full
								} else if strings.HasPrefix(wp, oldPrefix) {
									newPath = filepath.Join(full, strings.TrimPrefix(wp, oldPrefix))
								} else {
									continue
								}
								meta := wdMeta[wd]
								var curSt unix.Stat_t
								if lerr := unix.Lstat(newPath, &curSt); lerr != nil || uint64(curSt.Dev) != meta.dev || curSt.Ino != meta.ino {
									remapErr = true
									continue
								}
								delete(pathToWD, wp)
								delete(suspendedWDs, wd)
								wdToPath[wd] = newPath
								pathToWD[newPath] = wd
							}
							if remapErr {
								sum.GapDetected = true
								if sum.GapReason == "" {
									sum.GapReason = fmt.Sprintf("path identity verification failed after directory move to %s; watch coverage uncertain", full)
								}
								dropWatchSubtree(pm.path)
							}
						}
					}
				}
			}

			// Never emit events whose path falls outside authorized monitored roots!
			if !IsWithinAuthorizedRoots(full, cleanRoots) {
				continue
			}

			// Dynamic recursive subtree discovery for newly created OR populated moved-in directories.
			if opts.Recursive && (ev.Mask&unix.IN_ISDIR != 0) && (ev.Mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0) {
				sum.DynamicDirsAdded += addSubtree(full, rootDevFor(full), true)
			}

			if len(sum.Events) >= maxEvents {
				sum.EventCapHit = true
				sum.GapDetected = true
				knownDropped++
				if sum.GapReason == "" {
					sum.GapReason = fmt.Sprintf("bounded event cap (%d) reached; backpressure dropped events", maxEvents)
				}
				continue
			}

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

	// Report currently active watches (NOT a stale historical append-only list!).
	activePaths := make([]string, 0, len(wdToPath))
	for _, p := range wdToPath {
		activePaths = append(activePaths, p)
	}
	sort.Strings(activePaths)
	sum.WatchedPaths = activePaths
	sum.Completed = time.Now().UTC()

	cpErrStr := ""
	if opts.CheckpointPath != "" {
		if cerr := SaveCheckpoint(opts.CheckpointPath, Checkpoint{
			Schema:       "lasa.fim-checkpoint/v1",
			Timestamp:    sum.Completed,
			WatchedPaths: sum.WatchedPaths,
			EventCount:   len(sum.Events),
			GapDetected:  sum.GapDetected,
			GapReason:    sum.GapReason,
		}); cerr != nil {
			cpErrStr = cerr.Error()
			sum.GapDetected = true
			if sum.GapReason == "" {
				sum.GapReason = "checkpoint persistence failed: " + cpErrStr
			}
		}
	}
	sum.Health = buildHealthReport(&sum, expectedWatches, knownDropped, priorCheckpointFound, cpErrStr)
	return sum, nil
}

func buildHealthReport(sum *Summary, expectedWatches, knownDropped int, priorCP bool, cpErr string) *HealthReport {
	h := &HealthReport{
		UptimeSeconds:        sum.Completed.Sub(sum.Started).Seconds(),
		WatchedCount:         len(sum.WatchedPaths),
		ExpectedWatchCount:   expectedWatches,
		ActiveSensors:        []string{"linux-inotify"},
		EventCount:           len(sum.Events),
		KnownDroppedEvents:   knownDropped,
		KernelOverflowLost:   sum.QueueOverflow,
		QueueOverflow:        sum.QueueOverflow,
		Backpressure:         sum.EventCapHit,
		InvalidatedWatches:   sum.InvalidatedWDs,
		CheckpointError:      cpErr,
		PriorCheckpointFound: priorCP,
	}
	if sum.GapDetected {
		h.Limitations = append(h.Limitations, sum.GapReason)
	}
	if len(sum.WatchErrors) > 0 {
		h.Limitations = append(h.Limitations, fmt.Sprintf("%d watch registration error(s)", len(sum.WatchErrors)))
	}
	// Never report healthy if ANY gap, watch invalidation, overflow, backpressure,
	// root replacement, checkpoint failure, or watch shortfall occurred!
	h.Healthy = !sum.GapDetected && !sum.QueueOverflow && !sum.EventCapHit && !sum.RootReplaced &&
		sum.InvalidatedWDs == 0 && len(sum.WatchErrors) == 0 && cpErr == "" && h.WatchedCount >= h.ExpectedWatchCount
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
