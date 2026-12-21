//go:build darwin

package fim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	darwinMaxPendingMoves   = 256
	darwinMoveCookieTimeout = 5 * time.Second
	darwinVnodeFflags       = unix.NOTE_WRITE | unix.NOTE_DELETE | unix.NOTE_EXTEND |
		unix.NOTE_ATTRIB | unix.NOTE_RENAME | unix.NOTE_REVOKE
)

type darwinDevIno struct {
	dev uint64
	ino uint64
}

type darwinDirChild struct {
	name  string
	dev   uint64
	ino   uint64
	isDir bool
}

type darwinWatch struct {
	fd       int
	path     string
	dev      uint64
	ino      uint64
	isDir    bool
	isRoot   bool
	children map[string]darwinDirChild
}

type darwinPendingRename struct {
	oldPath string
	fd      int
	isDir   bool
	at      time.Time
}

// Watch monitors opts.Paths via native macOS BSD kqueue (EVFILT_VNODE) using
// O_EVTONLY|O_NOFOLLOW|O_CLOEXEC descriptors so monitoring never blocks volume
// unmount and never follows symlinks. Enforces bounded watch/handle and event
// caps, dynamic directory discovery, rename correlation, root invalidation,
// atomic checkpointing, and honest health reporting.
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
		maxPending = darwinMaxPendingMoves
	}
	moveExpire := opts.MoveExpireWindow
	if moveExpire <= 0 {
		moveExpire = darwinMoveCookieTimeout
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

	kq, err := unix.Kqueue()
	if err != nil {
		return sum, fmt.Errorf("kqueue: %w", err)
	}
	unix.CloseOnExec(kq)
	defer func() { _ = unix.Close(kq) }()

	// Wakeup pipe for immediate clean cancellation on ctx.Done().
	var wakePipe [2]int
	if perr := unix.Pipe(wakePipe[:]); perr != nil {
		return sum, fmt.Errorf("wakeup pipe: %w", perr)
	}
	unix.CloseOnExec(wakePipe[0])
	unix.CloseOnExec(wakePipe[1])
	_ = unix.SetNonblock(wakePipe[0], true)
	_ = unix.SetNonblock(wakePipe[1], true)

	if _, kerr := unix.Kevent(kq, []unix.Kevent_t{{
		Ident:  uint64(wakePipe[0]), // #nosec G115 -- valid open pipe fd
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_ADD | unix.EV_ENABLE | unix.EV_CLEAR,
	}}, nil, nil); kerr != nil {
		_ = unix.Close(wakePipe[0])
		_ = unix.Close(wakePipe[1])
		return sum, fmt.Errorf("register kqueue wakeup pipe: %w", kerr)
	}

	stopWake := make(chan struct{})
	wakeDone := make(chan struct{})
	go func() {
		defer close(wakeDone)
		select {
		case <-ctx.Done():
			_, _ = unix.Write(wakePipe[1], []byte{1})
		case <-stopWake:
		}
	}()
	defer func() {
		close(stopWake)
		<-wakeDone
		_ = unix.Close(wakePipe[0])
		_ = unix.Close(wakePipe[1])
	}()

	fdToWatch := map[int]*darwinWatch{}
	pathToFD := map[string]int{}
	defer func() {
		for fd := range fdToWatch {
			_ = unix.Close(fd)
		}
	}()

	rootSet := map[string]bool{}
	cleanRoots := make([]string, 0, len(opts.Paths))
	rootDevs := map[string]uint64{}
	expectedWatches := 0
	knownDropped := 0

	rootDevFor := func(p string) uint64 {
		for r, d := range rootDevs {
			if p == r || strings.HasPrefix(p, r+string(os.PathSeparator)) {
				return d
			}
		}
		return 0
	}

	snapshotDirChildren := func(dirPath string, anchorDev uint64) map[string]darwinDirChild {
		out := map[string]darwinDirChild{}
		entries, rerr := os.ReadDir(dirPath)
		if rerr != nil {
			return out
		}
		for _, ent := range entries {
			if ent.Type()&os.ModeSymlink != 0 {
				continue
			}
			childPath := filepath.Join(dirPath, ent.Name())
			var cst unix.Stat_t
			if err := unix.Lstat(childPath, &cst); err != nil {
				continue
			}
			if cst.Mode&unix.S_IFMT == unix.S_IFLNK {
				continue
			}
			cdev := uint64(cst.Dev) // #nosec G115 -- device identifier
			if opts.SameDeviceOnly && anchorDev != 0 && cdev != anchorDev {
				continue
			}
			isDir := cst.Mode&unix.S_IFMT == unix.S_IFDIR
			isReg := cst.Mode&unix.S_IFMT == unix.S_IFREG
			if !isDir && !isReg {
				continue
			}
			out[ent.Name()] = darwinDirChild{
				name:  ent.Name(),
				dev:   cdev,
				ino:   cst.Ino,
				isDir: isDir,
			}
		}
		return out
	}

	removeWatch := func(fd int, decrementExpected bool) {
		w, ok := fdToWatch[fd]
		if !ok {
			return
		}
		delete(fdToWatch, fd)
		if curFD, exists := pathToFD[w.path]; exists && curFD == fd {
			delete(pathToFD, w.path)
		}
		_ = unix.Close(fd)
		if decrementExpected && expectedWatches > 0 {
			expectedWatches--
		}
	}

	dropWatchSubtree := func(prefixPath string, pruneOutOfScope bool, decrementExpected bool) int {
		oldPrefix := prefixPath + string(os.PathSeparator)
		var toDrop []int
		for fd, w := range fdToWatch {
			if w.path == prefixPath || strings.HasPrefix(w.path, oldPrefix) {
				toDrop = append(toDrop, fd)
			}
		}
		for _, fd := range toDrop {
			removeWatch(fd, decrementExpected)
			if pruneOutOfScope {
				sum.OutOfScopePruned++
			}
		}
		return len(toDrop)
	}

	addWatch := func(p string, isRoot bool, anchorDev uint64) (*darwinWatch, bool) {
		clean := filepath.Clean(p)
		if fd, exists := pathToFD[clean]; exists {
			return fdToWatch[fd], true
		}
		expectedWatches++
		if len(fdToWatch) >= maxWatches {
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("watch limit (%d) reached; remaining paths omitted", maxWatches)
			return nil, false
		}
		var st unix.Stat_t
		if err := unix.Lstat(clean, &st); err != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, err))
			sum.GapDetected = true
			if sum.GapReason == "" {
				sum.GapReason = fmt.Sprintf("watch coverage uncertain: lstat failed on %s", clean)
			}
			return nil, false
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: symlink not watched", clean))
			return nil, false
		}
		fd, oerr := unix.Open(clean, unix.O_EVTONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ELOOP) || errors.Is(oerr, syscall.EFTYPE) {
				sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: symlink not watched", clean))
				return nil, false
			}
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, oerr))
			sum.GapDetected = true
			if sum.GapReason == "" {
				sum.GapReason = fmt.Sprintf("watch coverage uncertain: open O_EVTONLY failed on %s", clean)
			}
			return nil, false
		}
		var fst unix.Stat_t
		if ferr := unix.Fstat(fd, &fst); ferr != nil {
			_ = unix.Close(fd)
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: fstat: %v", clean, ferr))
			sum.GapDetected = true
			return nil, false
		}
		if fst.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = unix.Close(fd)
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: symlink not watched", clean))
			return nil, false
		}
		if _, kerr := unix.Kevent(kq, []unix.Kevent_t{{
			Ident:  uint64(fd), // #nosec G115 -- valid open descriptor
			Filter: unix.EVFILT_VNODE,
			Flags:  unix.EV_ADD | unix.EV_ENABLE | unix.EV_CLEAR,
			Fflags: darwinVnodeFflags,
		}}, nil, nil); kerr != nil {
			_ = unix.Close(fd)
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: kevent register: %v", clean, kerr))
			sum.GapDetected = true
			if sum.GapReason == "" {
				sum.GapReason = fmt.Sprintf("watch coverage uncertain: kqueue register failed on %s", clean)
			}
			return nil, false
		}
		isDir := fst.Mode&unix.S_IFMT == unix.S_IFDIR
		dev := uint64(fst.Dev) // #nosec G115 -- device identifier
		w := &darwinWatch{
			fd:     fd,
			path:   clean,
			dev:    dev,
			ino:    fst.Ino,
			isDir:  isDir,
			isRoot: isRoot,
		}
		if isDir {
			dirDev := anchorDev
			if dirDev == 0 {
				dirDev = dev
			}
			w.children = snapshotDirChildren(clean, dirDev)
		}
		fdToWatch[fd] = w
		pathToFD[clean] = fd
		return w, true
	}

	// addSubtree registers kqueue vnode watches on dirPath, its immediate
	// non-symlink regular files, and (when opts.Recursive) descendant directories
	// and files, bounded strictly by maxWatches and SameDeviceOnly.
	addSubtree := func(dirPath string, anchorDev uint64, dynamic bool, isRoot bool) int {
		cleanRoot := filepath.Clean(dirPath)
		var rootSt unix.Stat_t
		if err := unix.Lstat(cleanRoot, &rootSt); err != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", cleanRoot, err))
			sum.GapDetected = true
			return 0
		}
		if rootSt.Mode&unix.S_IFMT == unix.S_IFLNK {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: symlink not watched", cleanRoot))
			return 0
		}
		rdev := uint64(rootSt.Dev) // #nosec G115 -- device identifier
		if opts.SameDeviceOnly && anchorDev != 0 && rdev != anchorDev {
			return 0
		}
		dev := anchorDev
		if dev == 0 {
			dev = rdev
		}
		w, ok := addWatch(cleanRoot, isRoot, dev)
		if !ok {
			return 0
		}
		addedDirs := 0
		if dynamic && w.isDir {
			addedDirs++
		}
		if !w.isDir {
			return addedDirs
		}

		queue := []*darwinWatch{w}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			// Deterministic traversal order for reproducible watch budgets.
			names := make([]string, 0, len(cur.children))
			for name := range cur.children {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				child := cur.children[name]
				childPath := filepath.Join(cur.path, name)
				if child.isDir {
					if !opts.Recursive {
						continue
					}
					if cw, cok := addWatch(childPath, false, dev); cok {
						if dynamic {
							addedDirs++
						}
						queue = append(queue, cw)
					}
				} else {
					_, _ = addWatch(childPath, false, dev)
				}
			}
		}
		return addedDirs
	}

	for _, raw := range opts.Paths {
		clean := filepath.Clean(raw)
		rootSet[clean] = true
		cleanRoots = append(cleanRoots, clean)
		var st unix.Stat_t
		if err := unix.Lstat(clean, &st); err == nil && st.Mode&unix.S_IFMT != unix.S_IFLNK {
			rootDevs[clean] = uint64(st.Dev) // #nosec G115 -- device identifier
		}
		addSubtree(clean, rootDevs[clean], false, true)
	}
	if len(fdToWatch) == 0 {
		sum.Completed = time.Now().UTC()
		return sum, fmt.Errorf("no paths could be watched (%v)", sum.WatchErrors)
	}

	recordEvent := func(now time.Time, path string, mask uint32, actions []string, renamedFrom string) {
		if !IsWithinAuthorizedRoots(path, cleanRoots) {
			return
		}
		if len(sum.Events) >= maxEvents {
			sum.EventCapHit = true
			sum.GapDetected = true
			knownDropped++
			if sum.GapReason == "" {
				sum.GapReason = fmt.Sprintf("bounded event cap (%d) reached; backpressure dropped events", maxEvents)
			}
			return
		}
		if opts.CoalesceWindow > 0 && len(sum.Events) > 0 {
			last := &sum.Events[len(sum.Events)-1]
			if last.Path == path && now.Sub(last.Timestamp) <= opts.CoalesceWindow && renamedFrom == "" {
				last.Mask |= mask
				last.Actions = mergeActions(last.Actions, actions)
				last.CoalescedCount++
				last.Timestamp = now
				return
			}
		}
		domains, controls := MapPathToControls(path)
		sum.Events = append(sum.Events, Event{
			Timestamp:        now,
			Path:             path,
			Mask:             mask,
			Actions:          actions,
			RenamedFrom:      renamedFrom,
			CoalescedCount:   1,
			ImpactedDomains:  domains,
			ImpactedControls: controls,
		})
	}

	remapWatchPath := func(oldPath, newPath string, isDir bool) {
		if !isDir {
			if fd, ok := pathToFD[oldPath]; ok {
				delete(pathToFD, oldPath)
				fdToWatch[fd].path = newPath
				pathToFD[newPath] = fd
			}
			return
		}
		oldPrefix := oldPath + string(os.PathSeparator)
		var toRemap []int
		for fd, w := range fdToWatch {
			if w.path == oldPath || strings.HasPrefix(w.path, oldPrefix) {
				toRemap = append(toRemap, fd)
			}
		}
		for _, fd := range toRemap {
			w := fdToWatch[fd]
			delete(pathToFD, w.path)
			if w.path == oldPath {
				w.path = newPath
			} else {
				w.path = filepath.Join(newPath, strings.TrimPrefix(w.path, oldPrefix))
			}
			pathToFD[w.path] = fd
		}
	}

	pendingRenames := map[darwinDevIno]darwinPendingRename{}
	pruneExpiredRenames := func(now time.Time) {
		for id, pr := range pendingRenames {
			if now.Sub(pr.at) > moveExpire {
				delete(pendingRenames, id)
				dropWatchSubtree(pr.oldPath, true, true)
			}
		}
	}

	type dirDiffItem struct {
		dirPath string
		child   darwinDirChild
		full    string
	}

	reconcileDirs := func(dirs []*darwinWatch, now time.Time, fflagsByFD map[int]uint32, handledFDs map[int]bool) {
		if len(dirs) == 0 {
			return
		}
		disappearedByID := map[darwinDevIno]dirDiffItem{}
		disappearedList := []dirDiffItem{}
		appearedList := []dirDiffItem{}
		replacedNames := map[string]bool{}

		for _, dw := range dirs {
			if _, stillWatched := fdToWatch[dw.fd]; !stillWatched || !dw.isDir {
				continue
			}
			newChildren := snapshotDirChildren(dw.path, rootDevFor(dw.path))
			oldChildren := dw.children
			if oldChildren == nil {
				oldChildren = map[string]darwinDirChild{}
			}
			oldNames := make([]string, 0, len(oldChildren))
			for name := range oldChildren {
				oldNames = append(oldNames, name)
			}
			sort.Strings(oldNames)
			for _, name := range oldNames {
				oldEnt := oldChildren[name]
				newEnt, exists := newChildren[name]
				if !exists || newEnt.ino != oldEnt.ino || newEnt.dev != oldEnt.dev {
					item := dirDiffItem{dirPath: dw.path, child: oldEnt, full: filepath.Join(dw.path, name)}
					disappearedByID[darwinDevIno{dev: oldEnt.dev, ino: oldEnt.ino}] = item
					disappearedList = append(disappearedList, item)
					if exists {
						replacedNames[item.full] = true
					}
				}
			}

			newNames := make([]string, 0, len(newChildren))
			for name := range newChildren {
				newNames = append(newNames, name)
			}
			sort.Strings(newNames)
			for _, name := range newNames {
				newEnt := newChildren[name]
				oldEnt, exists := oldChildren[name]
				if !exists || newEnt.ino != oldEnt.ino || newEnt.dev != oldEnt.dev {
					appearedList = append(appearedList, dirDiffItem{
						dirPath: dw.path,
						child:   newEnt,
						full:    filepath.Join(dw.path, name),
					})
				}
			}
			dw.children = newChildren
		}

		consumedDisappeared := map[darwinDevIno]bool{}

		for _, app := range appearedList {
			id := darwinDevIno{dev: app.child.dev, ino: app.child.ino}
			if oldItem, ok := disappearedByID[id]; ok {
				consumedDisappeared[id] = true
				if fd, hadFD := pathToFD[oldItem.full]; hadFD {
					handledFDs[fd] = true
					remapWatchPath(oldItem.full, app.full, app.child.isDir)
				} else if app.child.isDir && opts.Recursive {
					sum.DynamicDirsAdded += addSubtree(app.full, rootDevFor(app.full), true, false)
				} else if !app.child.isDir {
					_, _ = addWatch(app.full, false, rootDevFor(app.full))
				}
				recordEvent(now, app.full, unix.NOTE_RENAME, []string{"rename", "moved_to"}, oldItem.full)
				continue
			}
			if pr, ok := pendingRenames[id]; ok {
				delete(pendingRenames, id)
				if pr.fd >= 0 {
					handledFDs[pr.fd] = true
				}
				remapWatchPath(pr.oldPath, app.full, app.child.isDir)
				recordEvent(now, app.full, unix.NOTE_RENAME, []string{"rename", "moved_to"}, pr.oldPath)
				continue
			}

			// Atomic replacement at same filename: retire old inode watch first.
			if replacedNames[app.full] {
				if oldFD, hadFD := pathToFD[app.full]; hadFD {
					handledFDs[oldFD] = true
					removeWatch(oldFD, true)
				}
			}

			recordEvent(now, app.full, unix.NOTE_WRITE, []string{"create"}, "")
			if app.child.isDir {
				if opts.Recursive {
					sum.DynamicDirsAdded += addSubtree(app.full, rootDevFor(app.full), true, false)
				}
			} else {
				_, _ = addWatch(app.full, false, rootDevFor(app.full))
			}
		}

		for _, dis := range disappearedList {
			id := darwinDevIno{dev: dis.child.dev, ino: dis.child.ino}
			if consumedDisappeared[id] {
				continue
			}
			if replacedNames[dis.full] {
				continue
			}
			fd, hasFD := pathToFD[dis.full]
			ff := uint32(0)
			if hasFD {
				ff = fflagsByFD[fd]
				handledFDs[fd] = true
			}
			if ff&unix.NOTE_RENAME != 0 && ff&unix.NOTE_DELETE == 0 {
				// Moved out of this directory; may arrive in another watched dir or out of scope.
				recordEvent(now, dis.full, unix.NOTE_RENAME, []string{"moved_from"}, "")
				if len(pendingRenames) >= maxPending {
					pruneExpiredRenames(now)
				}
				if len(pendingRenames) < maxPending {
					pfd := -1
					if hasFD {
						pfd = fd
					}
					pendingRenames[id] = darwinPendingRename{
						oldPath: dis.full,
						fd:      pfd,
						isDir:   dis.child.isDir,
						at:      now,
					}
				} else {
					sum.PendingMovesExhausted = true
					sum.GapDetected = true
					if sum.GapReason == "" {
						sum.GapReason = fmt.Sprintf("pending rename table exhausted (%d entries); watch scope and rename correlation uncertain", maxPending)
					}
					dropWatchSubtree(dis.full, true, true)
				}
				continue
			}

			recordEvent(now, dis.full, unix.NOTE_DELETE, []string{"delete"}, "")
			if dis.child.isDir {
				dropWatchSubtree(dis.full, false, true)
			} else if hasFD {
				removeWatch(fd, true)
			}
		}
	}

	evBuf := make([]unix.Kevent_t, 64)
	timeout := unix.Timespec{Nsec: 100_000_000} // 100ms bounded wait

	for {
		if ctx.Err() != nil {
			break
		}
		pruneExpiredRenames(time.Now().UTC())
		n, kerr := unix.Kevent(kq, nil, evBuf, &timeout)
		if kerr != nil {
			if errors.Is(kerr, syscall.EINTR) {
				continue
			}
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("kevent error: %v", kerr)
			break
		}
		if ctx.Err() != nil {
			break
		}
		if n <= 0 {
			continue
		}
		now := time.Now().UTC()
		pruneExpiredRenames(now)

		fflagsByFD := map[int]uint32{}
		orderedFDs := make([]int, 0, n)
		for i := 0; i < n; i++ {
			kev := evBuf[i]
			evFD := int(kev.Ident) // #nosec G115 -- descriptor identity from kqueue
			if evFD == wakePipe[0] {
				continue
			}
			if kev.Filter != unix.EVFILT_VNODE {
				continue
			}
			if _, seen := fflagsByFD[evFD]; !seen {
				orderedFDs = append(orderedFDs, evFD)
			}
			fflagsByFD[evFD] |= kev.Fflags
		}

		handledFDs := map[int]bool{}
		dirtyDirSet := map[int]bool{}
		var dirtyDirs []*darwinWatch

		addDirtyDir := func(dw *darwinWatch) {
			if dw != nil && dw.isDir && !dirtyDirSet[dw.fd] {
				dirtyDirSet[dw.fd] = true
				dirtyDirs = append(dirtyDirs, dw)
			}
		}

		// Phase 1: Root invalidation and revoke checks.
		for _, fd := range orderedFDs {
			w, ok := fdToWatch[fd]
			if !ok {
				continue
			}
			ff := fflagsByFD[fd]
			if w.isRoot && ff&(unix.NOTE_DELETE|unix.NOTE_RENAME|unix.NOTE_REVOKE) != 0 {
				var curSt unix.Stat_t
				lerr := unix.Lstat(w.path, &curSt)
				replaced := ff&unix.NOTE_REVOKE != 0 || lerr != nil || uint64(curSt.Dev) != w.dev || curSt.Ino != w.ino // #nosec G115 -- device comparison
				if replaced {
					handledFDs[fd] = true
					sum.RootReplaced = true
					sum.InvalidatedWDs++
					sum.GapDetected = true
					sum.GapReason = fmt.Sprintf("monitored root %s was deleted, moved, or revoked; coverage interrupted", w.path)
					recordEvent(now, w.path, ff, decodeDarwinRootMask(ff), "")
					dropWatchSubtree(w.path, false, false)
					continue
				}
			}
			if ff&unix.NOTE_REVOKE != 0 {
				handledFDs[fd] = true
				sum.InvalidatedWDs++
				sum.GapDetected = true
				if sum.GapReason == "" {
					sum.GapReason = fmt.Sprintf("watch revoked on %s; reconciliation recommended", w.path)
				}
				recordEvent(now, w.path, ff, []string{"revoke"}, "")
				dropWatchSubtree(w.path, false, false)
				continue
			}
			if w.isDir && ff&unix.NOTE_WRITE != 0 {
				addDirtyDir(w)
			}
			if !w.isRoot && ff&(unix.NOTE_DELETE|unix.NOTE_RENAME) != 0 {
				parentPath := filepath.Dir(w.path)
				if pfd, ok := pathToFD[parentPath]; ok {
					addDirtyDir(fdToWatch[pfd])
				}
			}
		}

		// Phase 2: Reconcile dirty directories (detect creates, deletes, renames).
		reconcileDirs(dirtyDirs, now, fflagsByFD, handledFDs)

		// Phase 3: Emit direct vnode events for remaining watched fds.
		for _, fd := range orderedFDs {
			if handledFDs[fd] {
				continue
			}
			w, ok := fdToWatch[fd]
			if !ok {
				continue
			}
			ff := fflagsByFD[fd]
			if w.isDir {
				// Directory NOTE_WRITE was already reconciled into child events above.
				rem := ff &^ (unix.NOTE_WRITE | unix.NOTE_EXTEND)
				if rem == 0 {
					continue
				}
				if rem&(unix.NOTE_DELETE|unix.NOTE_RENAME) != 0 {
					var curSt unix.Stat_t
					lerr := unix.Lstat(w.path, &curSt)
					if lerr != nil || uint64(curSt.Dev) != w.dev || curSt.Ino != w.ino { // #nosec G115 -- device comparison
						recordEvent(now, w.path, rem, decodeDarwinMask(rem), "")
						dropWatchSubtree(w.path, rem&unix.NOTE_RENAME != 0, true)
						continue
					}
				}
				if actions := decodeDarwinMask(rem); len(actions) > 0 {
					recordEvent(now, w.path, rem, actions, "")
				}
				continue
			}

			// Watched regular file event.
			if ff&unix.NOTE_DELETE != 0 {
				recordEvent(now, w.path, ff, decodeDarwinMask(ff), "")
				removeWatch(fd, true)
				continue
			}
			if ff&unix.NOTE_RENAME != 0 {
				var curSt unix.Stat_t
				lerr := unix.Lstat(w.path, &curSt)
				if lerr != nil || uint64(curSt.Dev) != w.dev || curSt.Ino != w.ino { // #nosec G115 -- device comparison
					recordEvent(now, w.path, ff, decodeDarwinMask(ff), "")
					removeWatch(fd, true)
					sum.OutOfScopePruned++
					continue
				}
			}
			if actions := decodeDarwinMask(ff); len(actions) > 0 {
				recordEvent(now, w.path, ff, actions, "")
			}
		}
	}

	activePaths := make([]string, 0, len(fdToWatch))
	for _, w := range fdToWatch {
		activePaths = append(activePaths, w.path)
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
	sum.Health = buildDarwinHealthReport(&sum, expectedWatches, knownDropped, priorCheckpointFound, cpErrStr)
	return sum, nil
}

func buildDarwinHealthReport(sum *Summary, expectedWatches, knownDropped int, priorCP bool, cpErr string) *HealthReport {
	h := &HealthReport{
		UptimeSeconds:        sum.Completed.Sub(sum.Started).Seconds(),
		WatchedCount:         len(sum.WatchedPaths),
		ExpectedWatchCount:   expectedWatches,
		ActiveSensors:        []string{"darwin_kqueue_vnode"},
		EventCount:           len(sum.Events),
		KnownDroppedEvents:   knownDropped,
		KernelOverflowLost:   sum.QueueOverflow,
		QueueOverflow:        sum.QueueOverflow,
		Backpressure:         sum.EventCapHit,
		InvalidatedWatches:   sum.InvalidatedWDs,
		CheckpointError:      cpErr,
		PriorCheckpointFound: priorCP,
	}
	if sum.GapDetected && sum.GapReason != "" {
		h.Limitations = append(h.Limitations, sum.GapReason)
	}
	if len(sum.WatchErrors) > 0 {
		h.Limitations = append(h.Limitations, fmt.Sprintf("%d watch registration error(s)", len(sum.WatchErrors)))
	}
	h.Healthy = !sum.GapDetected && !sum.QueueOverflow && !sum.EventCapHit && !sum.RootReplaced &&
		sum.InvalidatedWDs == 0 && len(sum.WatchErrors) == 0 && cpErr == "" && h.WatchedCount >= h.ExpectedWatchCount
	return h
}

func decodeDarwinMask(m uint32) []string {
	var out []string
	checks := []struct {
		bit  uint32
		name string
	}{
		{unix.NOTE_WRITE, "modify"},
		{unix.NOTE_EXTEND, "extend"},
		{unix.NOTE_ATTRIB, "attrib"},
		{unix.NOTE_RENAME, "rename"},
		{unix.NOTE_DELETE, "delete"},
		{unix.NOTE_REVOKE, "revoke"},
	}
	for _, c := range checks {
		if m&c.bit != 0 {
			out = append(out, c.name)
		}
	}
	return out
}

func decodeDarwinRootMask(m uint32) []string {
	var out []string
	if m&unix.NOTE_DELETE != 0 {
		out = append(out, "delete_self")
	}
	if m&unix.NOTE_RENAME != 0 {
		out = append(out, "move_self")
	}
	if m&unix.NOTE_REVOKE != 0 {
		out = append(out, "revoke")
	}
	if len(out) == 0 {
		return decodeDarwinMask(m)
	}
	return out
}

func mergeActions(existing, incoming []string) []string {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, a := range existing {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, a := range incoming {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}
