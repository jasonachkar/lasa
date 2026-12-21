package graph

import (
	"context"
	"strconv"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Canonical Windows-native trust graph edge types. EdgeWeakenedCodeIntegrity
// is shared with darwin.go (same meaning: a privileged executable's signature
// or integrity guarantee is weakened) rather than duplicated with a Win-
// prefixed name.
const (
	EdgeCanModifyServiceSurface   = "canModifyServiceSurface"
	EdgeCanModifyExecutionPath    = "canModifyExecutionPath"
	EdgeCanModifyScheduledTask    = "canModifyScheduledTask"
	EdgeCanModifyRegistrySurface  = "canModifyRegistrySurface"
	EdgeTargetsPrivilegeBoundary  = "targetsPrivilegeBoundary"
	EdgeWeakenedPlatformIntegrity = "weakenedPlatformIntegrity"
)

const (
	windowsPrivilegeBoundaryID   = "windows-boundary:privileged-execution"
	windowsCodeIntegrityNodeID   = "windows-boundary:code-integrity"
	windowsPlatformIntegrityNode = "windows-boundary:platform-integrity"
)

// BuildWindows constructs the base trust graph (via the shared buildLinuxGraph
// foundation, not Build/BuildContext, which dispatches to BuildWindows for a
// windows snapshot and would recurse) and enriches it with Windows-native
// trust relationships — both host-scoped aggregate boundary edges and concrete
// per-resource nodes/edges for specific writable services, execution
// directories, scheduled tasks, and sensitive registry keys — re-exporting
// s.Graph deterministically. Reachable from a real scan via BuildContext's
// OS-aware dispatch in graph.go.
func BuildWindows(s *domain.Snapshot) (*Index, error) {
	g, err := buildLinuxGraph(context.Background(), s)
	if err != nil {
		return nil, err
	}
	if err := BuildWindowsExtensions(g, s); err != nil {
		return nil, err
	}
	exported := g.Export()
	exported.Stats = s.Graph.Stats
	s.Graph = exported
	return g, nil
}

// windowsAggregate returns the integer value of a host-scoped, observed
// (never derived-from-unknown) Windows aggregate-count observation and its
// own observation ID for provenance, or ok=false if it was not observed, is
// not applicable, or did not parse as a non-negative integer. Mirrors
// winEvalObs/winEvalZero's parsing convention in internal/assessment so this
// package's notion of "nonzero" agrees with the catalog's.
func windowsAggregate(s *domain.Snapshot, key string) (n int, evID string, ok bool) {
	for _, o := range s.Observations {
		if o.Key != key || o.Subject != s.Host.ID {
			continue
		}
		if o.State != domain.Observed {
			return 0, "", false
		}
		v, err := strconv.Atoi(o.Value)
		if err != nil || v < 0 {
			return 0, "", false
		}
		return v, o.ID, true
	}
	return 0, "", false
}

// BuildWindowsExtensions models Windows-native security trust relationships
// on g with strict observation provenance and zero fabricated edges:
//   - Any of {writable service binary, writable service-binary directory,
//     weak service DACL, unquoted service path} nonzero -> host ->
//     canModifyServiceSurface -> privileged-execution boundary.
//   - Any of {writable PATH/system-program directory} nonzero -> host ->
//     canModifyExecutionPath -> privileged-execution boundary.
//   - Any of {writable scheduled-task XML, writable scheduled-task binary}
//     nonzero -> host -> canModifyScheduledTask -> privileged-execution
//     boundary.
//   - Unsigned privileged executables nonzero -> host ->
//     weakenedCodeIntegrity -> code-integrity boundary.
//   - Secure Boot, VBS, HVCI or Credential Guard observed off ->
//     host -> weakenedPlatformIntegrity -> platform-integrity boundary.
func BuildWindowsExtensions(g *Index, s *domain.Snapshot) error {
	if g == nil || s == nil {
		return nil
	}
	obsIDs := make(map[string]bool, len(s.Observations))
	for _, o := range s.Observations {
		if o.ID != "" {
			obsIDs[o.ID] = true
		}
	}

	addAggregateEdge := func(nodeID, nodeLabel, edgeType string, keys ...string) {
		var support []string
		for _, key := range keys {
			n, evID, ok := windowsAggregate(s, key)
			if ok && n > 0 && evID != "" {
				support = append(support, evID)
			}
		}
		if len(support) == 0 {
			return
		}
		g.AddNode(domain.Node{ID: nodeID, StableID: nodeID, Kind: "boundary", Label: nodeLabel})
		_ = g.AddEdge(domain.Edge{From: s.Host.ID, To: nodeID, Type: edgeType, Evidence: support}, obsIDs)
	}

	addAggregateEdge(windowsPrivilegeBoundaryID, "privileged execution boundary", EdgeCanModifyServiceSurface,
		"win.svc.writable_binaries_count", "win.svc.writable_binary_dirs_count",
		"win.svc.weak_dacls_count", "win.svc.unquoted_paths_count")

	addAggregateEdge(windowsPrivilegeBoundaryID, "privileged execution boundary", EdgeCanModifyExecutionPath,
		"win.fs.writable_path_dirs_count", "win.fs.writable_system_program_dirs_count")

	addAggregateEdge(windowsPrivilegeBoundaryID, "privileged execution boundary", EdgeCanModifyScheduledTask,
		"win.pers.writable_task_xml_count", "win.pers.system_tasks_writable_bins_count")

	addAggregateEdge(windowsCodeIntegrityNodeID, "code integrity boundary", EdgeWeakenedCodeIntegrity,
		"win.exec.unsigned_privileged_exes_count")

	addBooleanOffEdge := func(key string) {
		for _, o := range s.Observations {
			if o.Key != key || o.Subject != s.Host.ID || o.State != domain.Observed {
				continue
			}
			if o.Value == "false" && o.ID != "" {
				g.AddNode(domain.Node{ID: windowsPlatformIntegrityNode, StableID: windowsPlatformIntegrityNode, Kind: "boundary", Label: "platform integrity boundary"})
				_ = g.AddEdge(domain.Edge{From: s.Host.ID, To: windowsPlatformIntegrityNode, Type: EdgeWeakenedPlatformIntegrity, Evidence: []string{o.ID}}, obsIDs)
			}
			return
		}
	}
	for _, key := range []string{"win.boot.secure_boot_enabled", "win.boot.vbs_running", "win.boot.hvci_running", "win.boot.credential_guard_running"} {
		addBooleanOffEdge(key)
	}

	// Concrete per-resource trust-graph nodes & edges emitted by
	// WritableResourceCollector (specific writable services, execution PATH/system
	// directories, scheduled tasks, and sensitive registry keys).
	resourceSpec := map[string]struct {
		kind     string
		edgeType string
	}{
		"win.resource.writable_service":  {kind: "service", edgeType: EdgeCanModifyServiceSurface},
		"win.resource.writable_exec_dir": {kind: "directory", edgeType: EdgeCanModifyExecutionPath},
		"win.resource.writable_task":     {kind: "scheduled_task", edgeType: EdgeCanModifyScheduledTask},
		"win.resource.writable_regkey":   {kind: "registry_key", edgeType: EdgeCanModifyRegistrySurface},
	}
	for _, o := range s.Observations {
		spec, known := resourceSpec[o.Key]
		if !known || o.State != domain.Observed || o.ID == "" || o.Subject == "" || o.Subject == s.Host.ID {
			continue
		}
		label := o.Value
		if label == "" {
			label = o.Subject
		}
		g.AddNode(domain.Node{ID: o.Subject, StableID: o.Subject, Kind: spec.kind, Label: label})
		g.AddNode(domain.Node{ID: windowsPrivilegeBoundaryID, StableID: windowsPrivilegeBoundaryID, Kind: "boundary", Label: "privileged execution boundary"})
		_ = g.AddEdge(domain.Edge{From: s.Host.ID, To: o.Subject, Type: spec.edgeType, Evidence: []string{o.ID}}, obsIDs)
		_ = g.AddEdge(domain.Edge{From: o.Subject, To: windowsPrivilegeBoundaryID, Type: EdgeTargetsPrivilegeBoundary, Evidence: []string{o.ID}}, obsIDs)
	}

	return nil
}
