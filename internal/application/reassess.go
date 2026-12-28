package application

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
)

type ReassessOptions struct {
	OnlyUnknown bool
	ControlIDs  []string
	Baseline    string
	Profile     string
}

type ReassessResult struct {
	Snapshot      domain.Snapshot `json:"snapshot"`
	TargetedCount int             `json:"targeted_count"`
	ResolvedCount int             `json:"resolved_count"`
	ChangedIDs    []string        `json:"changed_ids,omitempty"`
	CompletedAt   time.Time       `json:"completed_at"`
}

type refreshPlan struct {
	targets    map[string]bool
	collectors map[string]bool
	specs      map[string]assessment.ControlSpec
	baseline   string
	policy     *assessment.PolicyFile
}

// ReassessControls refreshes selected evidence only. Local identity and policy
// checks run before any collector. No caller can merge arbitrary snapshots.
func ReassessControls(ctx context.Context, prev domain.Snapshot, engine Engine, cfg config.Config, opts ReassessOptions) (ReassessResult, error) {
	if err := ctx.Err(); err != nil {
		return ReassessResult{}, err
	}
	plan, err := planRefresh(prev, engine, cfg, opts, time.Now().UTC())
	if err != nil {
		return ReassessResult{}, err
	}
	if len(plan.targets) == 0 {
		return ReassessResult{Snapshot: prev, CompletedAt: time.Now().UTC()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	fresh, err := engine.scan(ctx, cfg, nil, &plan)
	if err != nil {
		return ReassessResult{}, fmt.Errorf("targeted collection: %w", err)
	}
	if err := compatibleScope(prev, fresh); err != nil {
		return ReassessResult{}, err
	}
	return plan.merge(ctx, prev, fresh, engine)
}

func checkHost(prev, live domain.Host) error {
	if strings.TrimSpace(prev.ID) == "" || prev.ID != live.ID {
		return errors.New("reassessment requires the same stable host identity")
	}
	if prev.OS == "" || prev.OS != live.OS || prev.Architecture == "" || prev.Architecture != live.Architecture {
		return errors.New("reassessment requires the same operating system and architecture")
	}
	if prev.Scope != live.Scope || strings.HasPrefix(live.Scope, "Offline rootfs") {
		return errors.New("incompatible host collection scope")
	}
	// A new boot does not invalidate machine identity. Within a boot the
	// namespace view must match. A container namespace cannot be carried
	// across a reboot using its parent's machine ID.
	if prev.BootID == live.BootID && (prev.PIDNamespace != live.PIDNamespace || prev.MountNamespace != live.MountNamespace || prev.NetworkNamespace != live.NetworkNamespace || prev.UserNamespace != live.UserNamespace) {
		return errors.New("host namespace changed, collect a new full report")
	}
	return nil
}

func planRefresh(prev domain.Snapshot, e Engine, cfg config.Config, opts ReassessOptions, now time.Time) (refreshPlan, error) {
	var p refreshPlan
	if err := checkHost(prev.Host, e.Host); err != nil {
		return p, err
	}
	if !e.AssessControls || cfg.OfflineRoot != "" {
		return p, errors.New("reassessment needs a live control assessment engine")
	}
	for _, d := range e.Diagnostics {
		if d.Operation == "read_identity" || d.Operation == "read_namespace" {
			return p, errors.New("stable local identity or namespace unavailable, run a new full scan")
		}
	}
	if prev.Schema != domain.SchemaVersion || prev.ScanID == "" || prev.Started.IsZero() || prev.Completed.Before(prev.Started) || prev.Completed.After(now) {
		return p, errors.New("incompatible report schema or collection timestamps")
	}
	if prev.Profile == "" || prev.Profile != cfg.Profile || opts.Profile != "" && opts.Profile != prev.Profile {
		return p, errors.New("reassessment profile must match the original scan")
	}
	fp, err := e.collectionFingerprint(cfg)
	if err != nil {
		return p, err
	}
	if prev.CollectionFingerprint == "" || fp != prev.CollectionFingerprint {
		return p, errors.New("missing or changed collection scope or rule pack, run a full scan")
	}
	a := prev.Assessment
	if a == nil || a.Baseline == "" || opts.Baseline != "" && opts.Baseline != a.Baseline {
		return p, errors.New("missing or incompatible baseline")
	}
	p.baseline = a.Baseline
	if cfg.BaselineFile != "" {
		policy, err := assessment.LoadPolicyFile(cfg.BaselineFile)
		if err != nil {
			return p, err
		}
		p.policy = policy
		p.baseline = policy.Extends
		if p.baseline == "" || p.baseline == "auto" {
			p.baseline, _ = assessment.ResolveBaseline("auto", prev.Platform)
		}
	}
	if cfg.Baseline != "" && cfg.Baseline != "auto" && cfg.Baseline != p.baseline {
		return p, errors.New("scan configuration changes the baseline")
	}
	if !assessment.IsValidBaseline(p.baseline) || p.baseline == "auto" {
		return p, errors.New("provide the matching baseline file for a custom policy")
	}
	specs := assessment.CatalogForOS(prev.Host.OS)
	if len(specs) == 0 || len(specs) != len(prev.ControlResults) || a.TotalControls != len(specs) {
		return p, errors.New("report does not contain the complete compatible control catalog")
	}
	if a.PolicyFingerprintVersion != assessment.PolicyFingerprintVersion || a.PolicyFingerprint != assessment.ComputePolicyFingerprint(p.baseline, a.Baseline, p.policy, specs, now) {
		return p, errors.New("policy or catalog changed, supply the original policy or run a full scan")
	}
	p.specs = make(map[string]assessment.ControlSpec, len(specs))
	for _, s := range specs {
		p.specs[s.ID] = s
	}
	seen := make(map[string]bool, len(specs))
	p.targets = make(map[string]bool)
	for _, c := range prev.ControlResults {
		sp, ok := p.specs[c.ID]
		if !ok || seen[c.ID] || c.Version != sp.Version || c.Domain != sp.Domain || c.Expected != sp.Expected || c.Severity != sp.Severity {
			return p, fmt.Errorf("duplicate or incompatible control %.96q", c.ID)
		}
		seen[c.ID] = true
		if r := c.Reassessment; r != nil && (r.LatestAt.Before(prev.Completed) || r.LatestAt.After(now) || r.Profile != prev.Profile || r.UpdatedStatus != c.Status || !r.OriginalAt.Equal(prev.Completed)) {
			return p, fmt.Errorf("inconsistent prior receipt for %s", c.ID)
		}
		if opts.OnlyUnknown && c.Status == domain.ControlUnknown {
			p.targets[c.ID] = true
		}
	}
	for _, raw := range opts.ControlIDs {
		for _, id := range assessment.Successors(raw) {
			if !seen[id] {
				return p, fmt.Errorf("unknown control ID %.96q for %s", id, prev.Host.OS)
			}
			p.targets[id] = true
		}
	}
	p.collectors = make(map[string]bool)
	for _, id := range slices.Sorted(maps.Keys(p.targets)) {
		sources := p.specs[id].Collectors()
		if len(sources) == 0 {
			return p, fmt.Errorf("no registered collector for %s", id)
		}
		for _, name := range sources {
			p.collectors[name] = true
		}
	}
	return p, nil
}

func compatibleScope(prev, fresh domain.Snapshot) error {
	if err := checkHost(prev.Host, fresh.Host); err != nil {
		return err
	}
	if fresh.Profile != prev.Profile || fresh.Started.Before(prev.Completed) || fresh.Completed.Before(fresh.Started) || fresh.ScanID == prev.ScanID {
		return errors.New("incompatible refresh source or timestamp")
	}
	a, b := prev.Platform, fresh.Platform
	if a == nil || b == nil || a.Environment == "" || a.Environment != b.Environment || a.DistroID != b.DistroID || a.Arch != b.Arch || a.IsHostRoot != b.IsHostRoot || a.UserNamespaceRoot != b.UserNamespaceRoot || a.WSLVersion != b.WSLVersion {
		return errors.New("cannot establish matching platform, visibility and privilege scope; reassess as the same user, or run a new full scan to change privileges")
	}
	if strings.Contains(a.Environment, "container") && prev.Host.BootID != fresh.Host.BootID {
		return errors.New("cannot establish container continuity across reboots")
	}
	return nil
}
