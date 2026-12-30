//go:build linux

// Package anomalies implements defensive compromise indicators and host
// anomaly assessment using strictly read-only evidence.
//
// SECURITY INVARIANT: Every anomaly is explicitly classified as
// observed_anomaly, configuration_deviation, integrity_mismatch, or
// evidence_conflict. LASA NEVER claims malware or rootkit certainty from
// heuristic indicators alone.
package anomalies

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root      linux.Reader
	RootPath  string
	Processes []domain.Process
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "anomalies",
		Version:  "1",
		Features: []string{"ld-preload-audit", "temp-exec-processes", "memfd-exec-detection"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("anomalies", "defensive runtime anomaly indicators (never claims malware certainty)")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}
	at := time.Now().UTC()
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "anomalies", st, at))
	}

	// 1. /etc/ld.so.preload presence (configuration_deviation / observed_anomaly)
	preloadEntries := []string{}
	preloadKnown := false
	preloadDenied := false
	if c.Root != nil {
		b.Coverage.Attempted++
		if raw, err := c.Root.Read("etc/ld.so.preload"); err == nil {
			b.Coverage.Successful++
			preloadKnown = true
			for _, line := range strings.Split(string(raw), "\n") {
				s := strings.TrimSpace(line)
				if s != "" && !strings.HasPrefix(s, "#") {
					preloadEntries = append(preloadEntries, s)
				}
			}
		} else if errors.Is(err, os.ErrNotExist) {
			b.Coverage.Successful++
			preloadKnown = true
		} else {
			b.Coverage.Inconclusive++
			if errors.Is(err, os.ErrPermission) {
				preloadDenied = true
			}
		}
	}
	if preloadKnown {
		fact("anomaly.ld_so_preload_entries", strconv.Itoa(len(preloadEntries)), "/etc/ld.so.preload", domain.Observed)
		if len(preloadEntries) > 0 {
			fact("anomaly.ld_so_preload_detail", strings.Join(preloadEntries[:min(8, len(preloadEntries))], ","), "/etc/ld.so.preload", domain.Observed)
		}
	} else {
		o := domain.Fact(c.HostID, "anomaly.ld_so_preload_entries", "", "/etc/ld.so.preload", "anomalies", domain.Unknown, at)
		if preloadDenied {
			o.ErrorCode = "PERMISSION_DENIED"
		}
		b.Observations = append(b.Observations, o)
	}

	// 2. Processes executing from temporary/volatile directories or memfd (/tmp, /var/tmp, /dev/shm, memfd:)
	volatileExecs := []string{}
	for _, p := range c.Processes {
		if p.Executable == "" {
			continue
		}
		if clean, ok := isVolatileExecPath(p.Executable); ok {
			volatileExecs = append(volatileExecs, fmt.Sprintf("observed_anomaly:%s(pid=%d):%s", p.Name, p.PID, clean))
		}
	}
	sort.Strings(volatileExecs)
	fact("anomaly.volatile_path_processes", strconv.Itoa(len(volatileExecs)), "/proc/*/exe", domain.Observed)
	if len(volatileExecs) > 0 {
		fact("anomaly.volatile_path_processes_detail", strings.Join(volatileExecs[:min(10, len(volatileExecs))], "; "), "/proc/*/exe", domain.Observed)
	}

	return b
}

func isVolatileExecPath(exe string) (string, bool) {
	trimmed := strings.TrimSpace(exe)
	if trimmed == "" {
		return "", false
	}
	if strings.HasPrefix(trimmed, "/memfd:") || strings.HasPrefix(trimmed, "memfd:") {
		return trimmed, true
	}
	clean := path.Clean(trimmed)
	for _, pref := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"} {
		if strings.HasPrefix(clean, pref) {
			return clean, true
		}
	}
	return "", false
}
