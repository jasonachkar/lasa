//go:build windows

package fim

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winNotifyFilter = windows.FILE_NOTIFY_CHANGE_FILE_NAME |
		windows.FILE_NOTIFY_CHANGE_DIR_NAME |
		windows.FILE_NOTIFY_CHANGE_ATTRIBUTES |
		windows.FILE_NOTIFY_CHANGE_SIZE |
		windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
		windows.FILE_NOTIFY_CHANGE_SECURITY

	// 64 KiB is the maximum ReadDirectoryChangesW buffer size supported across
	// both local NTFS and SMB shares without returning ERROR_INVALID_PARAMETER.
	winNotifyBufSize = 64 * 1024
)

type winWatch struct {
	watchPath    string // cleaned path originally requested by operator
	dirPath      string // directory opened for ReadDirectoryChanges
	filterFile   string // non-empty when operator requested a single regular file
	watchSubTree bool
	dirHandle    windows.Handle
	ovEvent      windows.Handle
	ov           windows.Overlapped
	buf          []byte
	mu           sync.Mutex // guards CancelIoEx vs handle close
	closed       bool
}

type winWatchMsg struct {
	watchPath   string
	dirPath     string
	filterFile  string
	records     []winNotifyRecord
	overflow    bool
	rootInvalid bool
	err         error
	observedAt  time.Time
}

type winNotifyRecord struct {
	action   uint32
	relPath  string
	fullPath string
}

// Watch monitors opts.Paths via native Win32 ReadDirectoryChanges with
// overlapped asynchronous I/O, reparse-point rejection, bounded watch and
// event caps, explicit ERROR_NOTIFY_ENUM_DIR overflow/gap reporting, atomic
// checkpoint persistence, and instant CancelIoEx shutdown on cancellation.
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

	cancelEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return sum, fmt.Errorf("CreateEvent(cancel): %w", err)
	}
	defer func() { _ = windows.CloseHandle(cancelEvent) }()

	var watches []*winWatch
	seenPaths := map[string]bool{}
	cleanRoots := make([]string, 0, len(opts.Paths))
	expectedWatches := 0

	cleanupWatches := func() {
		for _, w := range watches {
			w.mu.Lock()
			if !w.closed {
				w.closed = true
				_ = windows.CancelIoEx(w.dirHandle, &w.ov)
				_ = windows.CloseHandle(w.dirHandle)
				_ = windows.CloseHandle(w.ovEvent)
			}
			w.mu.Unlock()
		}
	}

	for _, raw := range opts.Paths {
		clean := filepath.Clean(raw)
		if seenPaths[clean] {
			continue
		}
		seenPaths[clean] = true
		cleanRoots = append(cleanRoots, clean)
		expectedWatches++

		if len(watches) >= maxWatches {
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("watch limit (%d) reached; remaining paths omitted", maxWatches)
			continue
		}

		w, werr := openWinWatch(clean, opts.Recursive)
		if werr != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, werr))
			if !errors.Is(werr, errWinReparsePoint) {
				sum.GapDetected = true
				if sum.GapReason == "" {
					sum.GapReason = fmt.Sprintf("watch coverage uncertain: failed to open %s", clean)
				}
			}
			continue
		}
		watches = append(watches, w)
	}

	if len(watches) == 0 {
		cleanupWatches()
		sum.Completed = time.Now().UTC()
		return sum, fmt.Errorf("no paths could be watched (%v)", sum.WatchErrors)
	}

	msgCh := make(chan winWatchMsg, 128)
	var wg sync.WaitGroup
	for _, w := range watches {
		wg.Add(1)
		go func(ww *winWatch) {
			defer wg.Done()
			runWinWatchLoop(ww, cancelEvent, msgCh)
		}(w)
	}

	stopDone := make(chan struct{})
	cancelWatcherDone := make(chan struct{})
	go func() {
		defer close(cancelWatcherDone)
		select {
		case <-ctx.Done():
			_ = windows.SetEvent(cancelEvent)
			for _, w := range watches {
				w.mu.Lock()
				if !w.closed {
					_ = windows.CancelIoEx(w.dirHandle, &w.ov)
				}
				w.mu.Unlock()
			}
		case <-stopDone:
		}
	}()

	activeWatches := map[string]bool{}
	for _, w := range watches {
		activeWatches[w.watchPath] = true
	}

	knownDropped := 0
	pendingRenameFrom := map[string]string{} // dirPath -> old fullPath

	recordEvent := func(now time.Time, path string, action uint32, actions []string, renamedFrom string) {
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
				last.Mask |= action
				last.Actions = mergeWinActions(last.Actions, actions)
				last.CoalescedCount++
				last.Timestamp = now
				return
			}
		}
		domains, controls := MapPathToControls(path)
		sum.Events = append(sum.Events, Event{
			Timestamp:        now,
			Path:             path,
			Mask:             action,
			Actions:          actions,
			RenamedFrom:      renamedFrom,
			CoalescedCount:   1,
			ImpactedDomains:  domains,
			ImpactedControls: controls,
		})
	}

	allWorkersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(allWorkersDone)
	}()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-allWorkersDone:
			break loop
		case msg := <-msgCh:
			if msg.overflow {
				sum.QueueOverflow = true
				sum.GapDetected = true
				sum.GapReason = "Windows ReadDirectoryChanges buffer overflowed (ERROR_NOTIFY_ENUM_DIR); exact number of lost events is unknown; reconciliation required"
				continue
			}
			if msg.rootInvalid {
				delete(activeWatches, msg.watchPath)
				sum.RootReplaced = true
				sum.InvalidatedWDs++
				sum.GapDetected = true
				sum.GapReason = fmt.Sprintf("monitored root %s handle invalidated or removed (%v); coverage interrupted", msg.watchPath, msg.err)
				continue
			}
			if msg.err != nil {
				sum.GapDetected = true
				if sum.GapReason == "" {
					sum.GapReason = fmt.Sprintf("ReadDirectoryChanges error on %s: %v", msg.watchPath, msg.err)
				}
				continue
			}
			for _, rec := range msg.records {
				if msg.filterFile != "" && !strings.EqualFold(filepath.Base(rec.fullPath), msg.filterFile) {
					continue
				}
				renamedFrom := ""
				if rec.action == windows.FILE_ACTION_RENAMED_OLD_NAME {
					pendingRenameFrom[msg.dirPath] = rec.fullPath
				} else if rec.action == windows.FILE_ACTION_RENAMED_NEW_NAME {
					if oldP, ok := pendingRenameFrom[msg.dirPath]; ok {
						renamedFrom = oldP
						delete(pendingRenameFrom, msg.dirPath)
					}
				}
				recordEvent(msg.observedAt, rec.fullPath, rec.action, decodeWinAction(rec.action), renamedFrom)
			}
		}
	}

	// Signal cancellation, cancel any in-flight overlapped I/O, wait for all
	// goroutines to finish before closing Win32 handles.
	_ = windows.SetEvent(cancelEvent)
	for _, w := range watches {
		w.mu.Lock()
		if !w.closed {
			_ = windows.CancelIoEx(w.dirHandle, &w.ov)
		}
		w.mu.Unlock()
	}
	close(stopDone)
	<-cancelWatcherDone
	<-allWorkersDone
	cleanupWatches()

	activePaths := make([]string, 0, len(activeWatches))
	for p := range activeWatches {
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
	sum.Health = buildWinHealthReport(&sum, expectedWatches, knownDropped, priorCheckpointFound, cpErrStr)
	return sum, nil
}

var errWinReparsePoint = errors.New("reparse point not watched")

func openWinWatch(cleanPath string, recursive bool) (*winWatch, error) {
	isDir, err := checkWinTargetNotReparse(cleanPath)
	if err != nil {
		return nil, err
	}
	dirPath := cleanPath
	filterFile := ""
	watchSubTree := recursive
	if !isDir {
		dirPath = filepath.Dir(cleanPath)
		filterFile = filepath.Base(cleanPath)
		watchSubTree = false
		if parentIsDir, perr := checkWinTargetNotReparse(dirPath); perr != nil {
			return nil, perr
		} else if !parentIsDir {
			return nil, fmt.Errorf("parent %s is not a directory", dirPath)
		}
	}

	p16, err := windows.UTF16PtrFromString(dirPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if ferr := windows.GetFileInformationByHandle(h, &fi); ferr != nil {
		_ = windows.CloseHandle(h)
		return nil, ferr
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, errWinReparsePoint
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("target %s is not a directory", dirPath)
	}

	ovEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("CreateEvent(overlapped): %w", err)
	}
	return &winWatch{
		watchPath:    cleanPath,
		dirPath:      dirPath,
		filterFile:   filterFile,
		watchSubTree: watchSubTree,
		dirHandle:    h,
		ovEvent:      ovEvent,
		ov:           windows.Overlapped{HEvent: ovEvent},
		buf:          make([]byte, winNotifyBufSize),
	}, nil
}

func checkWinTargetNotReparse(p string) (bool, error) {
	p16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var fi windows.ByHandleFileInformation
	if ferr := windows.GetFileInformationByHandle(h, &fi); ferr != nil {
		return false, ferr
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, errWinReparsePoint
	}
	return fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, nil
}

func runWinWatchLoop(w *winWatch, cancelEvent windows.Handle, out chan<- winWatchMsg) {
	waitHandles := []windows.Handle{cancelEvent, w.ovEvent}
	for {
		if err := windows.ResetEvent(w.ovEvent); err != nil {
			sendWinMsg(cancelEvent, out, winWatchMsg{
				watchPath:  w.watchPath,
				dirPath:    w.dirPath,
				err:        fmt.Errorf("ResetEvent: %w", err),
				observedAt: time.Now().UTC(),
			})
			return
		}
		w.ov = windows.Overlapped{HEvent: w.ovEvent}

		err := windows.ReadDirectoryChanges(
			w.dirHandle,
			&w.buf[0],
			uint32(winNotifyBufSize),
			w.watchSubTree,
			winNotifyFilter,
			nil,
			&w.ov,
			0,
		)
		if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
			if errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR) {
				sendWinMsg(cancelEvent, out, winWatchMsg{
					watchPath:  w.watchPath,
					dirPath:    w.dirPath,
					overflow:   true,
					observedAt: time.Now().UTC(),
				})
				continue
			}
			if isWinCancelErr(err) {
				return
			}
			sendWinMsg(cancelEvent, out, winWatchMsg{
				watchPath:   w.watchPath,
				dirPath:     w.dirPath,
				rootInvalid: isWinRootInvalidErr(err),
				err:         err,
				observedAt:  time.Now().UTC(),
			})
			return
		}

		waitRes, werr := windows.WaitForMultipleObjects(waitHandles, false, windows.INFINITE)
		if werr != nil {
			return
		}
		if waitRes == windows.WAIT_OBJECT_0 {
			// Cancellation requested: cancel pending I/O and drain completion before returning
			// so kernel does not write into w.buf after return.
			w.mu.Lock()
			if !w.closed {
				_ = windows.CancelIoEx(w.dirHandle, &w.ov)
			}
			w.mu.Unlock()
			var dummy uint32
			_ = windows.GetOverlappedResult(w.dirHandle, &w.ov, &dummy, true)
			return
		}
		if waitRes != windows.WAIT_OBJECT_0+1 {
			return
		}

		var bytesReturned uint32
		gerr := windows.GetOverlappedResult(w.dirHandle, &w.ov, &bytesReturned, false)
		now := time.Now().UTC()
		if gerr != nil {
			if errors.Is(gerr, windows.ERROR_NOTIFY_ENUM_DIR) {
				sendWinMsg(cancelEvent, out, winWatchMsg{
					watchPath:  w.watchPath,
					dirPath:    w.dirPath,
					overflow:   true,
					observedAt: now,
				})
				continue
			}
			if isWinCancelErr(gerr) {
				return
			}
			sendWinMsg(cancelEvent, out, winWatchMsg{
				watchPath:   w.watchPath,
				dirPath:     w.dirPath,
				rootInvalid: isWinRootInvalidErr(gerr),
				err:         gerr,
				observedAt:  now,
			})
			return
		}
		if bytesReturned == 0 {
			// Per Win32 ReadDirectoryChangesW specification, 0 bytes returned on
			// completion indicates buffer overflow with unknown dropped changes.
			sendWinMsg(cancelEvent, out, winWatchMsg{
				watchPath:  w.watchPath,
				dirPath:    w.dirPath,
				overflow:   true,
				observedAt: now,
			})
			continue
		}

		recs := parseFileNotifyRecords(w.dirPath, w.buf[:bytesReturned])
		if len(recs) > 0 {
			sendWinMsg(cancelEvent, out, winWatchMsg{
				watchPath:  w.watchPath,
				dirPath:    w.dirPath,
				filterFile: w.filterFile,
				records:    recs,
				observedAt: now,
			})
		}
	}
}

func sendWinMsg(cancelEvent windows.Handle, out chan<- winWatchMsg, msg winWatchMsg) {
	// Avoid blocking forever during shutdown if coordinator already exited.
	res, err := windows.WaitForSingleObject(cancelEvent, 0)
	if err == nil && res == windows.WAIT_OBJECT_0 {
		return
	}
	select {
	case out <- msg:
	default:
		// Retry briefly unless cancelled.
		select {
		case out <- msg:
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// parseFileNotifyRecords safely decodes a buffer of FILE_NOTIFY_INFORMATION
// structures using strict bounds checks and UTF-16LE decoding.
func parseFileNotifyRecords(dirPath string, buf []byte) []winNotifyRecord {
	const headerSize = int(unsafe.Offsetof(windows.FileNotifyInformation{}.FileName))
	var out []winNotifyRecord
	off := 0
	for off+headerSize <= len(buf) {
		nextEntryOffset := binary.LittleEndian.Uint32(buf[off : off+4])
		action := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		fileNameLenBytes := binary.LittleEndian.Uint32(buf[off+8 : off+12])

		nameStart := off + headerSize
		nameEnd := nameStart + int(fileNameLenBytes)
		if fileNameLenBytes == 0 || fileNameLenBytes%2 != 0 || nameEnd < nameStart || nameEnd > len(buf) {
			break
		}
		u16Len := int(fileNameLenBytes / 2)
		u16 := make([]uint16, u16Len)
		for i := 0; i < u16Len; i++ {
			u16[i] = binary.LittleEndian.Uint16(buf[nameStart+i*2 : nameStart+i*2+2])
		}
		rel := syscall.UTF16ToString(u16)
		if rel != "" {
			full := filepath.Clean(filepath.Join(dirPath, rel))
			out = append(out, winNotifyRecord{
				action:   action,
				relPath:  rel,
				fullPath: full,
			})
		}

		if nextEntryOffset == 0 {
			break
		}
		next := off + int(nextEntryOffset)
		if next <= off || next > len(buf) {
			break
		}
		off = next
	}
	return out
}

func isWinCancelErr(err error) bool {
	return errors.Is(err, windows.ERROR_OPERATION_ABORTED) || errors.Is(err, windows.ERROR_CANCELLED)
}

func isWinRootInvalidErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_INVALID_HANDLE) ||
		errors.Is(err, windows.ERROR_DELETE_PENDING) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func decodeWinAction(action uint32) []string {
	switch action {
	case windows.FILE_ACTION_ADDED:
		return []string{"create"}
	case windows.FILE_ACTION_REMOVED:
		return []string{"delete"}
	case windows.FILE_ACTION_MODIFIED:
		return []string{"modify"}
	case windows.FILE_ACTION_RENAMED_OLD_NAME:
		return []string{"moved_from"}
	case windows.FILE_ACTION_RENAMED_NEW_NAME:
		return []string{"rename", "moved_to"}
	default:
		return []string{fmt.Sprintf("action_%d", action)}
	}
}

func mergeWinActions(existing, incoming []string) []string {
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

func buildWinHealthReport(sum *Summary, expectedWatches, knownDropped int, priorCP bool, cpErr string) *HealthReport {
	h := &HealthReport{
		UptimeSeconds:        sum.Completed.Sub(sum.Started).Seconds(),
		WatchedCount:         len(sum.WatchedPaths),
		ExpectedWatchCount:   expectedWatches,
		ActiveSensors:        []string{"windows_read_directory_changes"},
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
