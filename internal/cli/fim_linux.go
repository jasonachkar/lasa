//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/collector/filesystem"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/monitor/fim"
	"github.com/spf13/cobra"
)

const maxFIMReassessPaths = 32

// runFIMReassessment executes bounded opt-in post-session targeted filesystem
// reassessment over changed paths strictly within authorizedRoots. It reports
// >32 path truncation, out-of-root rejections, unassessed non-filesystem
// controls, cancellation, time-budget exhaustion, and errors explicitly.
func runFIMReassessment(ctx context.Context, authorizedRoots []string, events []fim.Event, budget time.Duration) *fim.ReassessmentResult {
	cleanAuthRoots := make([]string, 0, len(authorizedRoots))
	for _, r := range authorizedRoots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		abs, err := filepath.Abs(r)
		if err == nil {
			cleanAuthRoots = append(cleanAuthRoots, filepath.Clean(abs))
		} else {
			cleanAuthRoots = append(cleanAuthRoots, filepath.Clean(r))
		}
	}

	var result *fim.ReassessmentResult
	schedRes, rerr := fim.ScheduleReassessment(ctx, events, budget, func(rctx context.Context, domains, controls []string) (string, error) {
		if err := rctx.Err(); err != nil {
			return "", err
		}

		seenPaths := map[string]bool{}
		var validPaths []string
		rejectedOutOfScope := 0
		for _, ev := range events {
			if strings.TrimSpace(ev.Path) == "" {
				continue
			}
			cleanPath := filepath.Clean(ev.Path)
			if abs, err := filepath.Abs(cleanPath); err == nil {
				cleanPath = abs
			}
			if !fim.IsWithinAuthorizedRoots(cleanPath, cleanAuthRoots) {
				rejectedOutOfScope++
				continue
			}
			if info, lerr := os.Lstat(cleanPath); lerr == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					rejectedOutOfScope++
					continue
				}
				if resolved, eerr := filepath.EvalSymlinks(cleanPath); eerr == nil {
					if !fim.IsWithinAuthorizedRoots(resolved, cleanAuthRoots) {
						rejectedOutOfScope++
						continue
					}
				}
			}
			if !seenPaths[cleanPath] {
				seenPaths[cleanPath] = true
				validPaths = append(validPaths, cleanPath)
			}
		}
		sort.Strings(validPaths)

		truncated := false
		omitted := 0
		targetRoots := validPaths
		if len(validPaths) > maxFIMReassessPaths {
			truncated = true
			omitted = len(validPaths) - maxFIMReassessPaths
			targetRoots = validPaths[:maxFIMReassessPaths]
		}

		wantFS := map[string]bool{}
		var unassessed []string
		for _, cid := range controls {
			if fim.IsFilesystemReassessableControl(cid) {
				wantFS[cid] = true
			} else {
				unassessed = append(unassessed, cid)
			}
		}
		sort.Strings(unassessed)

		var limitations []string
		if len(unassessed) > 0 {
			limitations = append(limitations, fmt.Sprintf("filesystem-only post-session reassessment cannot provide a complete authentication, network, kernel, or service assessment (%d requested control(s) unassessed; run a full lasa scan)", len(unassessed)))
		}
		if truncated {
			limitations = append(limitations, fmt.Sprintf("changed path count (%d) exceeded bounded reassessment cap (%d); %d path(s) omitted", len(validPaths), maxFIMReassessPaths, omitted))
		}
		if rejectedOutOfScope > 0 {
			limitations = append(limitations, fmt.Sprintf("%d event path(s) rejected because they resolved outside authorized --paths roots", rejectedOutOfScope))
		}

		var evalIDs, failIDs, unkIDs []string
		filesCollected := 0
		var collectErr error
		if len(targetRoots) > 0 && len(wantFS) > 0 {
			cfg := config.Config{
				Roots:    targetRoots,
				MaxFiles: 256,
				MaxDepth: 1,
			}
			hostID := domain.Hash("lasa.fim-reassess/v1", strings.Join(cleanAuthRoots, ","))
			batch := (filesystem.Collector{Config: cfg, HostID: hostID}).Collect(rctx)
			filesCollected = len(batch.Files)
			if err := rctx.Err(); err != nil {
				collectErr = err
			} else if !batch.Coverage.Complete && (batch.Coverage.Inconclusive > 0 || len(batch.Diagnostics) > 0) {
				collectErr = fmt.Errorf("filesystem reassessment incomplete (inconclusive=%d diagnostics=%d)", batch.Coverage.Inconclusive, len(batch.Diagnostics))
			}
			snap := domain.Snapshot{
				Host:         domain.Host{ID: hostID, OS: "linux"},
				Platform:     &domain.PlatformInfo{Environment: "native"},
				Files:        batch.Files,
				Observations: batch.Observations,
				Coverage:     []domain.Coverage{batch.Coverage},
			}
			ctrlRes, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "server"})
			for _, cr := range ctrlRes {
				if !wantFS[cr.ID] {
					continue
				}
				evalIDs = append(evalIDs, cr.ID)
				switch cr.Status {
				case domain.ControlFail:
					failIDs = append(failIDs, cr.ID)
				case domain.ControlUnknown, domain.ControlError:
					unkIDs = append(unkIDs, cr.ID)
				}
			}
		}

		detail := fmt.Sprintf("filesystem-only post-session reassessment over %d/%d in-scope path(s) (%d file(s) collected): evaluated=%d failed=%d unknown=%d unassessed=%d",
			len(targetRoots), len(validPaths), filesCollected, len(evalIDs), len(failIDs), len(unkIDs), len(unassessed))
		result = &fim.ReassessmentResult{
			TriggeredAt:        time.Now().UTC(),
			Scope:              "filesystem_only_targeted_post_session",
			EventCount:         len(events),
			Domains:            domains,
			Controls:           controls,
			EvaluatedIDs:       evalIDs,
			FailedIDs:          failIDs,
			UnknownIDs:         unkIDs,
			UnassessedControls: unassessed,
			AssessedPaths:      len(targetRoots),
			TruncatedPaths:     truncated,
			OmittedPaths:       omitted,
			RejectedOutOfScope: rejectedOutOfScope,
			Limitations:        limitations,
			Detail:             detail,
		}
		return detail, collectErr
	})
	if result == nil {
		cp := schedRes
		result = &cp
	}
	if schedRes.BudgetExhausted || errors.Is(rerr, context.DeadlineExceeded) {
		result.BudgetExhausted = true
	}
	if schedRes.Cancelled || errors.Is(rerr, context.Canceled) {
		result.Cancelled = true
	}
	if rerr != nil {
		result.Error = rerr.Error()
	}
	return result
}

func monitorCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "monitor",
		Short: "Bounded opt-in file integrity monitoring with targeted post-session reassessment (never enabled during ordinary scans)",
	}
	var paths []string
	var duration, coalesce time.Duration
	var maxEvents, maxWatches int
	var recursive, sameDevice, reassess bool
	var checkpointPath, output string
	fimCmd := &cobra.Command{
		Use:     "fim",
		Short:   "Bounded opt-in Linux inotify file integrity monitoring with targeted post-session filesystem reassessment",
		Long:    "Runs a time-bounded, opt-in Linux inotify monitoring session (not a persistent background daemon) with optional read-only post-session filesystem reassessment restricted strictly to authorized --paths roots.",
		Example: "  lasa monitor fim --paths /etc/ssh,/etc/sudoers.d --recursive --reassess --duration 30s --checkpoint /var/lib/lasa/fim.cp --output fim.json",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if len(paths) == 0 {
				return failure("CONFIG_INVALID", "validate", "--paths", fmt.Errorf("specify at least one path to monitor"))
			}
			if duration <= 0 || duration > 24*time.Hour {
				return failure("CONFIG_INVALID", "validate", "--duration", fmt.Errorf("--duration must be between 1ms and 24h"))
			}
			sum, err := fim.Watch(c.Context(), fim.Options{
				Paths:          paths,
				Duration:       duration,
				MaxWatches:     maxWatches,
				MaxEvents:      maxEvents,
				Recursive:      recursive,
				SameDeviceOnly: sameDevice,
				CoalesceWindow: coalesce,
				CheckpointPath: checkpointPath,
			})
			if err != nil {
				return failure("MONITOR_FAILED", "watch", strings.Join(paths, ","), err)
			}
			if reassess && len(sum.Events) > 0 {
				sum.Reassessment = runFIMReassessment(c.Context(), paths, sum.Events, 10*time.Second)
			}
			raw, merr := json.MarshalIndent(sum, "", "  ")
			if merr != nil {
				return merr
			}
			return write(c, raw, output)
		},
	}
	fimCmd.Flags().StringSliceVar(&paths, "paths", nil, "comma-separated directories or files to monitor via inotify")
	fimCmd.Flags().DurationVar(&duration, "duration", 10*time.Second, "bounded monitoring duration (e.g., 10s, 5m)")
	fimCmd.Flags().BoolVar(&recursive, "recursive", true, "recursively watch subdirectories and dynamically watch newly created or moved-in directories")
	fimCmd.Flags().BoolVar(&sameDevice, "same-device", true, "do not cross mount boundaries when recursing")
	fimCmd.Flags().IntVar(&maxWatches, "max-watches", fim.DefaultMaxWatches, "maximum inotify watch descriptors before reporting coverage gap")
	fimCmd.Flags().IntVar(&maxEvents, "max-events", fim.DefaultMaxEvents, "maximum recorded inotify events before flagging backpressure gap")
	fimCmd.Flags().DurationVar(&coalesce, "coalesce", 0, "optional debounce window to coalesce burst writes to the same path")
	fimCmd.Flags().BoolVar(&reassess, "reassess", false, "run bounded read-only targeted control reassessment over changed paths when events occur")
	fimCmd.Flags().StringVar(&checkpointPath, "checkpoint", "", "optional persistent private checkpoint path for restart recovery")
	fimCmd.Flags().StringVar(&output, "output", "", "private atomic JSON destination")
	root.AddCommand(fimCmd)
	return root
}
