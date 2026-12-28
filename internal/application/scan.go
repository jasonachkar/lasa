package application

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/correlation"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
	"github.com/jasonachkar/lasa/internal/rules"
	"github.com/jasonachkar/lasa/internal/vuln"
)

type Stage func(*domain.Snapshot) []collector.Collector
type Engine struct {
	Host        domain.Host
	Stages      []Stage
	Rules       []rules.Rule
	Diagnostics []domain.Diagnostic
	// AssessControls enables security baseline control evaluation and offline
	// vulnerability matching. Enabled automatically by Linux().
	AssessControls bool
	// ExportLimit overrides the JSON export size budget; zero uses the
	// report reader limit.
	ExportLimit int
}

func (e Engine) Scan(parent context.Context, c config.Config) (domain.Snapshot, error) {
	return e.ScanWithProgress(parent, c, nil)
}

// collectionFingerprint binds evidence visibility and correlation semantics
// without storing local paths or configuration contents. Timeouts and worker
// counts can vary independently of which resources the operator authorized.
func (e Engine) collectionFingerprint(c config.Config) (string, error) {
	pack, err := json.Marshal(e.Rules)
	if err != nil {
		return "", fmt.Errorf("fingerprint rule pack: %w", err)
	}
	parts := []string{"lasa.collection/v1", c.Profile, c.Proc, c.OfflineRoot, c.IntegrityBaseline, c.VulnDBPath, c.VulnPubKey,
		fmt.Sprint(c.MaxProcesses, c.MaxFDs, c.MaxFiles, c.MaxDepth, c.MaxRead, c.SensorDuration), string(pack)}
	return domain.Hash(append(parts, c.Roots...)...), nil
}

type ScanPhase uint8

const (
	ScanCollecting ScanPhase = iota + 1
	ScanEvaluating
)

// ScanEventStatus reports real lifecycle transitions for collectors and analysis phases.
type ScanEventStatus string

const (
	EventStarted   ScanEventStatus = "started"
	EventCompleted ScanEventStatus = "completed"
	EventPartial   ScanEventStatus = "partial"
	EventFailed    ScanEventStatus = "failed"
)

// ScanEvent carries actual collector or phase lifecycle progress without
// inventing percentages or unmeasured work totals.
type ScanEvent struct {
	Phase      ScanPhase
	Name       string // collector ID (process, network, kernel, identity, filesystem, sensor) or "correlate"/"evaluate"
	Status     ScanEventStatus
	Attempted  int
	Successful int
	Gaps       int
	Detail     string
	Elapsed    time.Duration
}

// ScanWithProgress reports phase changes. The callback should return promptly
// because collection has the same deadline as Scan.
func (e Engine) ScanWithProgress(parent context.Context, c config.Config, progress func(ScanPhase)) (domain.Snapshot, error) {
	if progress == nil {
		return e.ScanWithEvents(parent, c, nil)
	}
	var last ScanPhase
	return e.ScanWithEvents(parent, c, func(ev ScanEvent) {
		if ev.Phase != 0 && ev.Phase != last {
			last = ev.Phase
			progress(ev.Phase)
		}
	})
}

// ScanWithEvents reports real collector and evaluation lifecycle events.
func (e Engine) ScanWithEvents(parent context.Context, c config.Config, onEvent func(ScanEvent)) (domain.Snapshot, error) {
	return e.scan(parent, c, onEvent, nil)
}

// scan shares the collection deadline and stage ordering with targeted
// reassessment. A refresh never invokes an unselected collector.
func (e Engine) scan(parent context.Context, c config.Config, onEvent func(ScanEvent), plan *refreshPlan) (domain.Snapshot, error) {
	s := domain.Snapshot{}
	if err := c.Validate(); err != nil {
		return s, fmt.Errorf("CONFIG_INVALID: %w", err)
	}
	if err := parent.Err(); err != nil {
		return s, err
	}
	ctx, cancel := context.WithTimeout(parent, c.Timeout)
	defer cancel()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return s, fmt.Errorf("scan identity entropy: %w", err)
	}
	started := time.Now().UTC()
	fp, err := e.collectionFingerprint(c)
	if err != nil {
		return s, err
	}
	s = domain.Snapshot{CollectionFingerprint: fp, Schema: domain.SchemaVersion, ScannerVersion: domain.Version, ScanID: hex.EncodeToString(id[:]), Started: started, Profile: c.Profile, Host: e.Host, Complete: len(e.Diagnostics) == 0, Diagnostics: append([]domain.Diagnostic(nil), e.Diagnostics...)}
	emit := func(ev ScanEvent) {
		if onEvent != nil {
			ev.Elapsed = time.Since(started)
			onEvent(ev)
		}
	}
	emit(ScanEvent{Phase: ScanCollecting, Name: "collect", Status: EventStarted})
	for _, stage := range e.Stages {
		collectors := stage(&s)
		if len(collectors) > 16 {
			return s, fmt.Errorf("collector stage exceeds concurrency budget of 16")
		}
		results := make(chan domain.Batch, len(collectors))
		var wg sync.WaitGroup
		for _, source := range collectors {
			desc := source.Descriptor()
			if plan != nil && !plan.collectors[desc.ID] {
				continue
			}
			emit(ScanEvent{Phase: ScanCollecting, Name: desc.ID, Status: EventStarted})
			wg.Add(1)
			go func(source collector.Collector, desc collector.Descriptor) {
				name := desc.ID
				defer wg.Done()
				b := source.Collect(ctx)
				if desc.Version != "" {
					b.Coverage.Version = desc.Version
				}
				status := EventCompleted
				if !b.Coverage.Complete {
					if b.Coverage.Successful == 0 && b.Coverage.Attempted > 0 {
						status = EventFailed
					} else {
						status = EventPartial
					}
				}
				emit(ScanEvent{
					Phase:      ScanCollecting,
					Name:       name,
					Status:     status,
					Attempted:  b.Coverage.Attempted,
					Successful: b.Coverage.Successful,
					Gaps:       b.Coverage.Skipped + b.Coverage.Inconclusive,
					Detail:     collectorProgressDetail(name, b),
				})
				results <- b
			}(source, desc)
		}
		wg.Wait()
		close(results)
		var batches []domain.Batch
		for b := range results {
			batches = append(batches, b)
		}
		sort.Slice(batches, func(i, j int) bool { return batches[i].Coverage.Collector < batches[j].Coverage.Collector })
		for _, b := range batches {
			merge(&s, b)
		}
	}
	if ctx.Err() != nil {
		s.Complete = false
		s.Diagnostics = append(s.Diagnostics, diagnostics.New("scan", "collect", s.ScanID, ctx.Err()))
	}
	s.Completed = time.Now().UTC()
	emit(ScanEvent{Phase: ScanEvaluating, Name: "correlate", Status: EventStarted})
	for i := range s.RuntimeEvents {
		e := &s.RuntimeEvents[i]
		for _, p := range s.Processes {
			if e.BootID == s.Host.BootID && p.Namespaces["pid"] == "pid:[4026531836]" && int64(p.PID) == int64(e.PID) && p.StartTime == e.StartBootNS/10000000 {
				e.StaticSubject = p.ID
				break
			}
		}
	}
	if plan != nil {
		if err := ctx.Err(); err != nil {
			return s, err
		}
		if plan.targets["LASA-PKG-004"] {
			matchVulnerabilities(&s, c)
		}
		normalizeEvidence(&s)
		s.Completed = time.Now().UTC()
		s.ControlResults, _, _ = assessment.Evaluate(&s, assessment.Options{Baseline: plan.baseline, Policy: plan.policy, Selected: plan.targets})
		s = domain.SanitizeSnapshot(s)
		s.Sort()
		return s, ctx.Err()
	}
	collected := cloneCollected(s)
	if err := e.analyzeWithConfig(&s, c, emit); err != nil {
		s = domain.SanitizeSnapshot(s)
		return s, err
	}
	// s is not referenced after this call, so the full analysis can be
	// reclaimed while a reduced scope is analyzed.
	fitted, err := e.fitExport(collected, s, c)
	if err != nil {
		return domain.SanitizeSnapshot(fitted), err
	}
	fitted.Completed = time.Now().UTC()
	return domain.SanitizeSnapshot(fitted), nil
}

func collectorProgressDetail(name string, b domain.Batch) string {
	switch name {
	case "process":
		return fmt.Sprintf("%d processes", len(b.Processes))
	case "network":
		return fmt.Sprintf("%d sockets", len(b.Sockets))
	case "filesystem":
		return fmt.Sprintf("%d files", len(b.Files))
	case "kernel":
		return fmt.Sprintf("%d controls", len(b.Controls))
	case "identity":
		return fmt.Sprintf("%d observations", len(b.Observations))
	case "sensor":
		return fmt.Sprintf("%d events", len(b.RuntimeEvents))
	default:
		if b.Coverage.Successful > 0 {
			return fmt.Sprintf("%d checked", b.Coverage.Successful)
		}
		return ""
	}
}

// analyzeWithConfig derives graph relationships and evaluates rules over
// collected evidence. It is deterministic for a given collected snapshot.
func (e Engine) analyzeWithConfig(s *domain.Snapshot, c config.Config, emit func(ScanEvent)) error {
	if e.AssessControls {
		matchVulnerabilities(s, c)
	}
	if _, err := graph.Build(s); err != nil {
		if emit != nil {
			emit(ScanEvent{Phase: ScanEvaluating, Name: "correlate", Status: EventFailed})
		}
		return fmt.Errorf("GRAPH_INVALID: %w", err)
	}
	if emit != nil {
		emit(ScanEvent{
			Phase:      ScanEvaluating,
			Name:       "correlate",
			Status:     EventCompleted,
			Successful: len(s.Graph.Nodes),
			Detail:     fmt.Sprintf("%d nodes, %d edges", len(s.Graph.Nodes), len(s.Graph.Edges)),
		})
		emit(ScanEvent{Phase: ScanEvaluating, Name: "evaluate", Status: EventStarted})
	}
	correlation.Evaluate(s, e.Rules)
	if e.AssessControls {
		normalizeEvidence(s)
		// 2. Cross-domain risk correlation (listeners + firewall + MAC + CVEs + second-order).
		correlation.EvaluateCrossDomain(s)

		// 3. Explicit security control catalog & baseline verdict.
		var policy *assessment.PolicyFile
		if c.BaselineFile != "" {
			var perr error
			policy, perr = assessment.LoadPolicyFile(c.BaselineFile)
			if perr != nil {
				return fmt.Errorf("BASELINE_POLICY_INVALID: %w", perr)
			}
		}
		ctrls, baseAssess, ctrlFindings := assessment.Evaluate(s, assessment.Options{
			Baseline:     c.Baseline,
			Policy:       policy,
			EmitFindings: true,
		})
		s.ControlResults = ctrls
		s.Assessment = &baseAssess
		existing := make(map[string]bool, len(s.Findings))
		for _, f := range s.Findings {
			existing[f.ID] = true
		}
		for _, cf := range ctrlFindings {
			if !existing[cf.ID] {
				s.Findings = append(s.Findings, cf)
				existing[cf.ID] = true
			}
		}
	}
	if emit != nil {
		emit(ScanEvent{
			Phase:      ScanEvaluating,
			Name:       "evaluate",
			Status:     EventCompleted,
			Attempted:  len(e.Rules) + len(s.ControlResults),
			Successful: len(s.Findings),
			Detail:     fmt.Sprintf("%d findings, %d controls", len(s.Findings), len(s.ControlResults)),
		})
	}
	sort.Slice(s.Diagnostics, func(i, j int) bool {
		a, b := s.Diagnostics[i], s.Diagnostics[j]
		return a.Component+a.Target+a.Operation+a.Code < b.Component+b.Target+b.Operation+b.Code
	})
	s.Sort()
	return nil
}

// cloneCollected copies the collected evidence before analysis mutates and
// sorts it, so the analysis can be repeated over a reduced file scope.
func cloneCollected(s domain.Snapshot) domain.Snapshot {
	c := s
	c.Processes = slices.Clone(s.Processes)
	c.Sockets = slices.Clone(s.Sockets)
	c.Interfaces = slices.Clone(s.Interfaces)
	c.Mounts = slices.Clone(s.Mounts)
	c.Files = slices.Clone(s.Files)
	c.Services = slices.Clone(s.Services)
	c.Containers = slices.Clone(s.Containers)
	c.Controls = slices.Clone(s.Controls)
	c.Packages = slices.Clone(s.Packages)
	c.Observations = slices.Clone(s.Observations)
	c.RuntimeEvents = slices.Clone(s.RuntimeEvents)
	c.Diagnostics = slices.Clone(s.Diagnostics)
	c.Coverage = slices.Clone(s.Coverage)
	c.Graph = domain.Graph{}
	c.Findings = nil
	c.Evaluations = nil
	c.ControlResults = nil
	c.Assessment = nil
	c.Vulnerabilities = nil
	c.VulnDB = nil
	return c
}
func merge(s *domain.Snapshot, b domain.Batch) {
	s.RuntimeEvents = append(s.RuntimeEvents, b.RuntimeEvents...)
	s.LostRuntimeEvents += b.LostRuntimeEvents
	s.Processes = append(s.Processes, b.Processes...)
	s.Sockets = append(s.Sockets, b.Sockets...)
	s.Interfaces = append(s.Interfaces, b.Interfaces...)
	s.Mounts = append(s.Mounts, b.Mounts...)
	s.Files = append(s.Files, b.Files...)
	s.Services = append(s.Services, b.Services...)
	s.Containers = append(s.Containers, b.Containers...)
	s.Controls = append(s.Controls, b.Controls...)
	s.Packages = append(s.Packages, b.Packages...)
	if b.Platform != nil {
		s.Platform = b.Platform
	}
	s.Observations = append(s.Observations, b.Observations...)
	s.Diagnostics = append(s.Diagnostics, b.Diagnostics...)
	s.Coverage = append(s.Coverage, b.Coverage)
	s.Complete = s.Complete && b.Coverage.Complete
}

func offlinePlatformVulnDBStatus(hostOS string, now time.Time, maxAge time.Duration) domain.VulnDBStatus {
	var (
		source   string
		updated  time.Time
		count    int
		loadErr  error
		flagName string
	)
	switch hostOS {
	case "darwin":
		flagName = "macos"
		db, err := vuln.LoadAppleAdvisoryDB(vuln.AppleDefaultDBPath())
		loadErr = err
		source = db.Source
		updated = db.UpdatedAt
		count = len(db.Advisories)
	case "windows":
		flagName = "windows"
		db, err := vuln.LoadWindowsAdvisoryDB(vuln.WindowsDefaultDBPath())
		loadErr = err
		source = db.Source
		updated = db.UpdatedAt
		count = len(db.Advisories)
	}
	if loadErr != nil || count == 0 {
		return domain.VulnDBStatus{
			Available: false,
			Reason:    fmt.Sprintf("local %s advisory database not found; run 'lasa db update --platform %s' to populate offline advisory intelligence", flagName, flagName),
		}
	}
	ageHours := 0
	stale := false
	if !updated.IsZero() {
		age := now.Sub(updated)
		if age > 0 {
			ageHours = int(age.Hours())
			stale = maxAge > 0 && age > maxAge
		}
	}
	reason := ""
	if stale {
		reason = fmt.Sprintf("advisory database is stale (%d hours old); run 'lasa db update --platform %s'", ageHours, flagName)
	}
	return domain.VulnDBStatus{
		Available:     true,
		Stale:         stale,
		Source:        source,
		UpdatedAt:     updated,
		AgeHours:      ageHours,
		AdvisoryCount: count,
		DistroCovered: true,
		Reason:        reason,
	}
}

func matchVulnerabilities(s *domain.Snapshot, c config.Config) {
	// 1. Offline package vulnerability matching (strictly zero network calls)
	// followed by runtime exposure and privilege context enrichment BEFORE
	// building the trust graph so vulnerability nodes and verifiedAgainst
	// edges are populated in s.Graph.
	hostOS := strings.ToLower(strings.TrimSpace(s.Host.OS))
	if c.VulnDBPath == "" && (hostOS == "darwin" || hostOS == "windows") {
		dbStatus := offlinePlatformVulnDBStatus(hostOS, time.Now().UTC(), vuln.DefaultMaxAge)
		s.VulnDB = &dbStatus
	} else {
		dbPath := c.VulnDBPath
		if dbPath == "" {
			dbPath = vuln.DefaultDBPath()
		}
		var db *vuln.AdvisoryDB
		var loadErr error
		pubKeyHex := c.VulnPubKey
		if pubKeyHex == "" {
			pubKeyHex = os.Getenv("LASA_VULN_PUBKEY")
		}
		if pubKeyHex != "" {
			pubKey, kerr := vuln.ParseTrustedEd25519KeyHex(pubKeyHex)
			if kerr != nil {
				loadErr = kerr
			} else {
				// Strictly enforces Ed25519 signed manifest with ZERO fallback to unsigned DB!
				db, loadErr = vuln.LoadDBWithTrust(dbPath, pubKey)
			}
		} else {
			db, loadErr = vuln.LoadDB(dbPath)
		}
		distro, release := "", ""
		if s.Platform != nil {
			distro = s.Platform.DistroID
			release = s.Platform.DistroVersion
		}
		vulns, dbStatus := vuln.Match(s.Packages, distro, release, db, loadErr, time.Now().UTC(), vuln.DefaultMaxAge)
		s.Vulnerabilities = vulns
		s.VulnDB = &dbStatus
		intel := vuln.LoadThreatIntelCatalog(dbPath)
		vuln.EnrichSnapshot(s, intel)
	}
}

func normalizeEvidence(s *domain.Snapshot) {
	// Normalize evidence assurance metadata across observations so downstream
	// controls, policy checks, and reports share one authoritative model.
	for i := range s.Observations {
		if s.Observations[i].Assurance == 0 {
			s.Observations[i].Assurance = domain.ClassifyObservationAssurance(s.Observations[i])
		}
		if s.Observations[i].OSScope == "" {
			s.Observations[i].OSScope = s.Host.OS
		}
	}

}
