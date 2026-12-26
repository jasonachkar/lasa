package application

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
)

// ReassessOptions selects which controls to re-evaluate without unnecessarily
// discarding unaffected verified evidence from an existing snapshot.
type ReassessOptions struct {
	OnlyUnknown bool
	ControlIDs  []string
	Baseline    string
	Profile     string
}

// ReassessResult reports the merged snapshot and exact reassessment delta.
type ReassessResult struct {
	Snapshot      domain.Snapshot `json:"snapshot"`
	TargetedCount int             `json:"targeted_count"`
	ResolvedCount int             `json:"resolved_count"`
	ChangedIDs    []string        `json:"changed_ids,omitempty"`
	CompletedAt   time.Time       `json:"completed_at"`
}

// ReassessControls runs a targeted fresh scan for the specified control IDs
// (or all UNKNOWN controls in prev when OnlyUnknown is true) and merges fresh
// observations and control results into a copy of prev with explicit timestamps
// and provenance. It never fabricates PASS or overwrites verified evidence with
// stale data.
func ReassessControls(ctx context.Context, prev domain.Snapshot, engine Engine, cfg config.Config, opts ReassessOptions) (ReassessResult, error) {
	if ctx.Err() != nil {
		return ReassessResult{}, ctx.Err()
	}
	targets := make(map[string]bool)
	for _, id := range opts.ControlIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			targets[id] = true
		}
	}
	if opts.OnlyUnknown {
		for _, cr := range prev.ControlResults {
			if cr.Status == domain.ControlUnknown {
				targets[cr.ID] = true
			}
		}
	}
	if len(targets) == 0 {
		return ReassessResult{
			Snapshot:    prev,
			CompletedAt: time.Now().UTC(),
		}, nil
	}
	if opts.Profile != "" {
		cfg.Profile = opts.Profile
	}
	fresh, err := engine.Scan(ctx, cfg)
	if err != nil {
		return ReassessResult{}, fmt.Errorf("targeted reassessment scan failed: %w", err)
	}

	merged := MergeTargetedReassessment(prev, fresh, targets, opts.Baseline)
	return merged, nil
}

// MergeTargetedReassessment merges fresh results strictly for target control IDs
// into prev while recording before->after status transitions.
func MergeTargetedReassessment(prev, fresh domain.Snapshot, targets map[string]bool, baseline string) ReassessResult {
	now := time.Now().UTC()
	out := prev
	freshByControl := make(map[string]domain.ControlResult, len(fresh.ControlResults))
	for _, cr := range fresh.ControlResults {
		freshByControl[cr.ID] = cr
	}

	obsByID := make(map[string]domain.Observation, len(out.Observations)+len(fresh.Observations))
	for _, o := range out.Observations {
		obsByID[o.ID] = o
	}
	for _, o := range fresh.Observations {
		domain.SanitizeObservation(&o)
		obsByID[o.ID] = o
	}
	mergedObs := make([]domain.Observation, 0, len(obsByID))
	for _, o := range obsByID {
		mergedObs = append(mergedObs, o)
	}
	out.Observations = mergedObs

	results := make([]domain.ControlResult, len(out.ControlResults))
	copy(results, out.ControlResults)
	var changed []string
	resolved := 0
	for i := range results {
		id := results[i].ID
		if !targets[id] {
			continue
		}
		fr, ok := freshByControl[id]
		if !ok {
			continue
		}
		prevStatus := results[i].Status
		results[i] = fr
		if prevStatus != fr.Status {
			changed = append(changed, id)
			if prevStatus == domain.ControlUnknown && (fr.Status == domain.ControlPass || fr.Status == domain.ControlFail || fr.Status == domain.ControlNotApplicable) {
				resolved++
			}
		}
	}
	slices.Sort(changed)
	out.ControlResults = results
	out.Completed = now

	if baseline == "" && prev.Assessment != nil {
		baseline = prev.Assessment.Baseline
	}
	if baseline == "" {
		switch out.Host.OS {
		case "darwin", "macos":
			baseline = "macos-developer"
		case "windows":
			baseline = "windows-workstation"
		default:
			baseline = "server"
		}
	}
	// Recompute assessment summary deterministically from merged results.
	summary := domain.BaselineAssessment{
		Baseline:      baseline,
		TotalControls: len(results),
	}
	for _, r := range results {
		switch r.Status {
		case domain.ControlPass:
			summary.Passed++
		case domain.ControlFail:
			summary.Failed++
		case domain.ControlUnknown:
			summary.Unknown++
		case domain.ControlNotApplicable:
			summary.NotApplicable++
		case domain.ControlError:
			summary.Errors++
		}
	}
	if summary.Failed > 0 {
		summary.Verdict = domain.VerdictFail
	} else if summary.Unknown > 0 || summary.Errors > 0 {
		summary.Verdict = domain.VerdictInconclusive
	} else {
		summary.Verdict = domain.VerdictPass
	}
	out.Assessment = &summary
	out = domain.SanitizeSnapshot(out)

	return ReassessResult{
		Snapshot:      out,
		TargetedCount: len(targets),
		ResolvedCount: resolved,
		ChangedIDs:    changed,
		CompletedAt:   now,
	}
}
