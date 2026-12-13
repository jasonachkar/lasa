//go:build linux

package fim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Watch monitors opts.Paths via native Linux inotify until ctx is cancelled or
// opts.Duration elapses. Returns explicit QueueOverflow/GapDetected on IN_Q_OVERFLOW.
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
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF

	wdToPath := map[int32]string{}
	for _, raw := range opts.Paths {
		if len(wdToPath) >= maxWatches {
			sum.GapDetected = true
			sum.GapReason = fmt.Sprintf("watch limit (%d) reached; remaining paths omitted", maxWatches)
			break
		}
		clean := filepath.Clean(raw)
		wd, werr := unix.InotifyAddWatch(fd, clean, watchMask)
		if werr != nil {
			sum.WatchErrors = append(sum.WatchErrors, fmt.Sprintf("%s: %v", clean, werr))
			continue
		}
		wdToPath[int32(wd)] = clean // #nosec G115 -- inotify watch descriptors are small non-negative ints
		sum.WatchedPaths = append(sum.WatchedPaths, clean)
	}
	sort.Strings(sum.WatchedPaths)
	if len(wdToPath) == 0 {
		sum.Completed = time.Now().UTC()
		return sum, fmt.Errorf("no paths could be watched (%v)", sum.WatchErrors)
	}

	buf := make([]byte, 16384)
	pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} // #nosec G115 -- valid open fd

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
				sum.GapReason = "kernel inotify event queue overflowed (IN_Q_OVERFLOW); some filesystem events were lost"
				continue
			}
			if len(sum.Events) >= maxEvents {
				sum.EventCapHit = true
				sum.GapDetected = true
				if sum.GapReason == "" {
					sum.GapReason = fmt.Sprintf("bounded event cap (%d) reached", maxEvents)
				}
				continue
			}
			base := wdToPath[ev.Wd]
			full := base
			if len(nameBytes) > 0 {
				full = filepath.Join(base, string(nameBytes))
			}
			sum.Events = append(sum.Events, Event{
				Timestamp: now,
				Path:      full,
				Mask:      ev.Mask,
				Actions:   decodeMask(ev.Mask),
			})
		}
	}

	sum.Completed = time.Now().UTC()
	return sum, nil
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
	}
	for _, c := range checks {
		if m&c.bit != 0 {
			out = append(out, c.name)
		}
	}
	return out
}
