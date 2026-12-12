package application

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/correlation"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
	"github.com/jasonachkar/lasa/internal/rules"
)

type Stage func(*domain.Snapshot) []collector.Collector
type Engine struct {
	Host        domain.Host
	Stages      []Stage
	Rules       []rules.Rule
	Diagnostics []domain.Diagnostic
	// ExportLimit overrides the JSON export size budget; zero uses the
	// report reader limit.
	ExportLimit int
}

func (e Engine) Scan(parent context.Context, c config.Config) (domain.Snapshot, error) {
	return e.ScanWithProgress(parent, c, nil)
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
	s = domain.Snapshot{Schema: domain.SchemaVersion, ScannerVersion: domain.Version, ScanID: hex.EncodeToString(id[:]), Started: started, Profile: c.Profile, Host: e.Host, Complete: len(e.Diagnostics) == 0, Diagnostics: append([]domain.Diagnostic(nil), e.Diagnostics...)}
	emit := func(ev ScanEvent) {
		if onEvent != nil {
			ev.Elapsed = time.Since(started)
			onEvent(ev)
		}
	}
	emit(ScanEvent{Phase: ScanCollecting, Name: "collect", Status: EventStarted})
	for _, stage := range e.Stages {
		collectors := stage(&s)
		if len(collectors) > 8 {
			return s, fmt.Errorf("collector stage exceeds concurrency budget of 8")
		}
		results := make(chan domain.Batch, len(collectors))
		var wg sync.WaitGroup
		for _, source := range collectors {
			desc := source.Descriptor()
			emit(ScanEvent{Phase: ScanCollecting, Name: desc.ID, Status: EventStarted})
			wg.Add(1)
			go func(source collector.Collector, name string) {
				defer wg.Done()
				b := source.Collect(ctx)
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
			}(source, desc.ID)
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
	collected := cloneCollected(s)
	if err := e.analyzeWithEvents(&s, emit); err != nil {
		return s, err
	}
	// s is not referenced after this call, so the full analysis can be
	// reclaimed while a reduced scope is analyzed.
	fitted, err := e.fitExport(collected, s)
	if err != nil {
		return fitted, err
	}
	fitted.Completed = time.Now().UTC()
	return fitted, nil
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

// analyze derives graph relationships and evaluates rules over collected
// evidence. It is deterministic for a given collected snapshot.
func (e Engine) analyze(s *domain.Snapshot) error {
	return e.analyzeWithEvents(s, nil)
}

func (e Engine) analyzeWithEvents(s *domain.Snapshot, emit func(ScanEvent)) error {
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
	if emit != nil {
		emit(ScanEvent{
			Phase:      ScanEvaluating,
			Name:       "evaluate",
			Status:     EventCompleted,
			Attempted:  len(e.Rules),
			Successful: len(s.Findings),
			Detail:     fmt.Sprintf("%d findings from %d rules", len(s.Findings), len(e.Rules)),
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
	c.Observations = slices.Clone(s.Observations)
	c.RuntimeEvents = slices.Clone(s.RuntimeEvents)
	c.Diagnostics = slices.Clone(s.Diagnostics)
	c.Coverage = slices.Clone(s.Coverage)
	c.Graph = domain.Graph{}
	c.Findings = nil
	c.Evaluations = nil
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
	s.Observations = append(s.Observations, b.Observations...)
	s.Diagnostics = append(s.Diagnostics, b.Diagnostics...)
	s.Coverage = append(s.Coverage, b.Coverage)
	s.Complete = s.Complete && b.Coverage.Complete
}
