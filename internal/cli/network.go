package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
	"github.com/jasonachkar/lasa/internal/tui"
	"github.com/spf13/cobra"
)

const (
	maxNetworkInputs = 256
	maxNetworkBytes  = 128 << 20
)

func loadEnvironment(reportPaths, importPaths []string) (netsec.Environment, error) {
	return loadEnvironmentWithin(reportPaths, importPaths, maxNetworkBytes)
}

func loadEnvironmentWithin(reportPaths, importPaths []string, remaining int64) (netsec.Environment, error) {
	if len(reportPaths)+len(importPaths) > maxNetworkInputs {
		return netsec.Environment{}, fmt.Errorf("supply at most %d files", maxNetworkInputs)
	}
	var snaps []domain.Snapshot
	for i, rp := range reportPaths {
		if remaining <= 0 {
			return netsec.Environment{}, fmt.Errorf("aggregate network input budget exhausted")
		}
		raw, err := storage.Read(rp, min(remaining, report.MaxInput))
		if err != nil {
			return netsec.Environment{}, fmt.Errorf("report %d requires a readable regular file within input limits", i+1)
		}
		remaining -= int64(len(raw))
		s, err := report.Decode(raw)
		if err != nil {
			return netsec.Environment{}, fmt.Errorf("report %d failed schema or evidence validation", i+1)
		}
		if len(s.Interfaces) > 128 {
			return netsec.Environment{}, fmt.Errorf("report interface limit exceeded")
		}
		for _, iface := range s.Interfaces {
			if len(iface.Addresses) > 128 {
				return netsec.Environment{}, fmt.Errorf("report address limit exceeded")
			}
		}
		part := domain.Snapshot{Host: s.Host, Profile: s.Profile, ScanID: s.ScanID, Completed: s.Completed, Assessment: s.Assessment, Interfaces: s.Interfaces}
		if len(reportPaths) == 1 && len(importPaths) == 0 {
			part.Sockets = s.Sockets
		}
		snaps = append(snaps, part)
	}
	var imports []netsec.TopologyImport
	assets, connections, relationships, segments, evidence := len(snaps), 0, 0, 0, 0
	for _, ip := range importPaths {
		imp, n, err := netsec.ReadTopology(ip, remaining)
		if err != nil {
			return netsec.Environment{}, err
		}
		remaining -= n
		assets += len(imp.Assets)
		connections += len(imp.Connections)
		relationships += len(imp.Relationships)
		segments += len(imp.Segments)
		for _, a := range imp.Assets {
			evidence += len(a.Evidence) + len(a.DeviceEvidence)
		}
		for _, c := range imp.Connections {
			if c.Evidence != nil {
				evidence++
			}
		}
		for _, r := range imp.Relationships {
			if r.Evidence != nil {
				evidence++
			}
		}
		if assets > netsec.MaxTopologyAssets || connections > netsec.MaxTopologyConnections || segments > netsec.MaxTopologySegments || relationships > netsec.MaxTopologyRelationships || evidence > netsec.MaxTopologyEvidence {
			return netsec.Environment{}, fmt.Errorf("aggregate topology or evidence budget exceeded")
		}
		imports = append(imports, imp)
	}
	now := time.Now().UTC()
	if len(imports) == 0 && len(snaps) == 1 {
		return netsec.BuildLocalPassiveEnvironment(snaps[0], now), nil
	}
	if len(snaps) == 0 && len(imports) == 0 {
		return netsec.Environment{}, fmt.Errorf("supply at least one --report <lasa.json> or --import <topology.json> (default mode is passive/offline; no active network scanning)")
	}
	return netsec.CombineOfflineReports(snaps, imports, now), nil
}

func networkCommand() *cobra.Command { return networkCommandWithDiscovery(discovery.Collect) }

func networkCommandWithDiscovery(collect func(context.Context) (discovery.Snapshot, error)) *cobra.Command {
	root := &cobra.Command{
		Use:   "network",
		Short: "Passive local and offline multi-asset network security posture analysis",
		Long:  "Analyzes host exposure, asset inventory, device capabilities, connection security, topology/segmentation, hypothetical compromise impact, and counterfactual defensive changes strictly from local snapshots or explicitly imported offline files. Never performs active network scanning.",
	}

	var reportPaths, importPaths []string
	var format, output, sourceAsset string
	var includeTopology bool
	var maxDepth int
	var filterClass, filterEnrollment, filterSegment, filterSeverity, filterOutcome, filterEvidence string
	var filterStale, interactiveUI bool

	addCommon := func(cmd *cobra.Command) {
		cmd.Flags().StringArrayVar(&reportPaths, "report", nil, "LASA host JSON report file(s) to include")
		cmd.Flags().StringArrayVar(&importPaths, "import", nil, "authorized offline topology/device-export JSON file(s)")
		cmd.Flags().StringVar(&format, "format", "terminal", "terminal, json, html, sarif, or secureobs")
		cmd.Flags().StringVar(&output, "output", "", "write output to file path")
		cmd.Flags().BoolVar(&includeTopology, "include-topology", false, "include detailed topology nodes/edges in exports (default: redacted)")
		cmd.Flags().StringVar(&filterClass, "class", "", "filter by device class")
		cmd.Flags().StringVar(&filterEnrollment, "enrollment", "", "filter by enrollment status")
		cmd.Flags().StringVar(&filterSegment, "segment", "", "filter by network segment")
		cmd.Flags().StringVar(&filterSeverity, "severity", "", "filter findings and device controls by severity")
		cmd.Flags().StringVar(&filterOutcome, "outcome", "", "filter device controls by PASS, FAIL, UNKNOWN or NOT_APPLICABLE")
		cmd.Flags().StringVar(&filterEvidence, "evidence-status", "", "filter device controls by evidence verification status")
		cmd.Flags().BoolVar(&filterStale, "stale", false, "show only stale assets")
		cmd.Flags().BoolVarP(&interactiveUI, "interactive", "i", false, "open the interactive network explorer")
	}

	applyFilter := func(env netsec.Environment) netsec.Environment {
		return netsec.FilterEnvironment(env, netsec.PostureFilter{
			Class:          netsec.AssetClass(filterClass),
			Enrollment:     netsec.EnrollmentStatus(filterEnrollment),
			SegmentID:      filterSegment,
			Severity:       filterSeverity,
			Outcome:        filterOutcome,
			EvidenceStatus: filterEvidence,
			OnlyStale:      filterStale,
		})
	}

	emitOut := func(c *cobra.Command, data []byte) error {
		if len(data) > report.MaxInput {
			return failure("RESOURCE_LIMIT", "network export", "--output", fmt.Errorf("network report exceeds output limit"))
		}
		if output != "" {
			if err := storage.AtomicWithParents(output, data); err != nil {
				return failure("OUTPUT_WRITE_FAILED", "network export", "--output", fmt.Errorf("cannot persist a private report at the supplied destination"))
			}
			return nil
		}
		return write(c, data, "")
	}

	viewOptions := func(c *cobra.Command) netsec.ExportOptions {
		_, tty := terminalWidth(c.OutOrStdout())
		interactive := output == "" && tty && format == "terminal"
		return netsec.ExportOptions{IncludeTopology: includeTopology, Interactive: interactive}
	}

	requireFormat := func() error {
		return report.ValidateNetworkFormat(format)
	}

	emitStructured := func(c *cobra.Command, env netsec.Environment, payload report.NetworkExport) error {
		switch format {
		case "json":
			raw, err := report.RenderNetworkJSON(env, includeTopology, false, payload)
			if err != nil {
				return err
			}
			return emitOut(c, raw)
		case "html":
			raw, err := report.RenderNetworkHTML(env, report.NetworkHTMLOptions{IncludeTopology: includeTopology})
			if err != nil {
				return err
			}
			return emitOut(c, raw)
		case "sarif":
			raw, err := report.RenderNetworkSARIF(env, includeTopology)
			if err != nil {
				return err
			}
			return emitOut(c, raw)
		case "secureobs":
			raw, err := report.RenderSecureObsNetworkJSON(env, includeTopology)
			if err != nil {
				return err
			}
			return emitOut(c, raw)
		}
		return nil
	}

	inventoryCmd := &cobra.Command{
		Use:   "inventory",
		Short: "List inventoried hosts, network devices, classification confidence, and conflicts",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network inventory", "--format", err)
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network inventory", "--report/--import", err)
			}
			env = applyFilter(env)
			if interactiveUI {
				if !viewOptions(c).Interactive {
					return failure("CONFIG_INVALID", "network inventory", "--interactive", fmt.Errorf("interactive view requires terminal output"))
				}
				return tui.RunNetwork(c.Context(), env, tuiOptions(c), c.InOrStdin(), c.OutOrStdout())
			}
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Summary: env.InventorySummary, Assets: env.Assets})
			}
			opt := viewOptions(c)
			view := netsec.ExportEnvironment(env, opt)
			lines := []string{fmt.Sprintf("Mode: %s | Total assets: %d | Stale: %d | Conflicts: %d", view.Mode, view.InventorySummary.Total, view.InventorySummary.StaleCount, view.InventorySummary.ConflictCount)}
			for _, a := range view.Assets {
				lines = append(lines, fmt.Sprintf("  %-24s class=%-20s state=%-9s enroll=%-10s source=%s", a.ID, a.Class, a.ClassificationState, a.Enrollment, a.EvidenceSource))
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(inventoryCmd)

	postureCmd := &cobra.Command{
		Use:   "posture",
		Short: "Summarize multi-level environment posture, coverage, and risk index",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network posture", "--format", err)
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network posture", "--report/--import", err)
			}
			env = applyFilter(env)
			if interactiveUI {
				if !viewOptions(c).Interactive {
					return failure("CONFIG_INVALID", "network posture", "--interactive", fmt.Errorf("interactive view requires terminal output"))
				}
				return tui.RunNetwork(c.Context(), env, tuiOptions(c), c.InOrStdin(), c.OutOrStdout())
			}
			sum := netsec.SummarizePosture(env, netsec.PostureFilter{})
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Posture: &sum, SegmentationFindings: env.SegmentationFindings, MissingVisibility: env.MissingVisibilityHints})
			}
			opt := viewOptions(c)
			view := netsec.ExportEnvironment(env, opt)
			lines := []string{
				fmt.Sprintf("Mode: %s | Assets: %d (enrolled=%d, unverified=%d, stale=%d)", sum.Mode, sum.TotalAssets, sum.EnrolledAssets, sum.UnverifiedAssets, sum.StaleAssets),
				fmt.Sprintf("Host controls: pass=%d fail=%d unknown=%d", sum.HostControlsPassed, sum.HostControlsFailed, sum.HostControlsUnknown),
				fmt.Sprintf("Device controls: pass=%d fail=%d unknown=%d (conclusive=%.1f%%)", sum.DeviceControlsPassed, sum.DeviceControlsFailed, sum.DeviceControlsUnknown, sum.ConclusiveCoveragePct),
				fmt.Sprintf("Segmentation findings: critical=%d high=%d medium=%d | RPI=%d/100 (not compromise probability)", sum.SegmentationCritical, sum.SegmentationHigh, sum.SegmentationMedium, sum.RiskPrioritizationIdx),
			}
			for _, h := range view.MissingVisibilityHints {
				lines = append(lines, "Visibility limit: "+h)
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(postureCmd)

	topologyCmd := &cobra.Command{
		Use:   "topology",
		Short: "Inspect typed network topology, segments, and segmentation risks",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network topology", "--format", err)
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network topology", "--report/--import", err)
			}
			env = applyFilter(env)
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Assets: env.Assets, Segments: env.Segments, Connections: env.Connections, Relationships: env.Relationships, SegmentationFindings: env.SegmentationFindings})
			}
			opt := viewOptions(c)
			view := netsec.ExportEnvironment(env, opt)
			lines := []string{fmt.Sprintf("Segments: %d | Connections: %d | Trust relationships: %d | Findings: %d", len(env.Segments), len(env.Connections), len(env.Relationships), len(view.SegmentationFindings))}
			for _, f := range view.SegmentationFindings {
				lines = append(lines, fmt.Sprintf("  [%s] %s: %s", strings.ToUpper(f.Severity), f.RuleID, f.Title))
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(topologyCmd)

	connectionsCmd := &cobra.Command{
		Use:   "connections",
		Short: "List observed/configured/potential connections with independent security dimensions",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network connections", "--format", err)
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network connections", "--report/--import", err)
			}
			env = applyFilter(env)
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Connections: env.Connections})
			}
			opt := viewOptions(c)
			view := netsec.ExportEnvironment(env, opt)
			var lines []string
			for _, conn := range view.Connections {
				lines = append(lines, fmt.Sprintf("%s -> %s [%s] state=%s transport=%s auth=%s iso=%s",
					conn.SourceAssetID, conn.DestAssetID, conn.Service, conn.State, conn.TransportSecurity, conn.EndpointAuth, conn.Isolation))
			}
			if len(view.Connections) == 0 {
				if opt.Interactive || opt.IncludeTopology {
					lines = append(lines, "No connections recorded in supplied offline inputs.")
				} else {
					lines = append(lines, "Connection details are omitted from shareable exports. Re-run with --include-topology for authorized local detail.")
				}
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(connectionsCmd)

	impactCmd := &cobra.Command{
		Use:   "impact",
		Short: "Read-only hypothetical compromise-impact analysis across authorized assets",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network impact", "--format", err)
			}
			if sourceAsset == "" {
				return failure("CONFIG_INVALID", "network impact", "--asset", fmt.Errorf("--asset <asset_id> is required"))
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network impact", "--report/--import", err)
			}
			env = applyFilter(env)
			rep, err := netsec.AnalyzeCompromiseImpact(env, sourceAsset, netsec.ImpactOptions{MaxDepth: maxDepth})
			if err != nil {
				return failure("CONFIG_INVALID", "network impact", "--asset", err)
			}
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Impact: &rep})
			}
			opt := viewOptions(c)
			exported := netsec.ExportImpact(rep, env, opt)
			lines := []string{
				fmt.Sprintf("HYPOTHETICAL DEFENSIVE IMPACT (source=%s)", exported.SourceAssetID),
				exported.Disclaimer,
				fmt.Sprintf("Strong=%d Conditional=%d Protected=%d Unknown=%d", exported.StrongCount, exported.ConditionalCnt, exported.ProtectedCount, exported.UnknownCount),
			}
			for _, a := range exported.Affected {
				lines = append(lines, fmt.Sprintf("  [hop %d] %-20s tier=%-24s action=%s", a.HopDepth, a.AssetID, a.Tier, a.DefensiveAction))
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(impactCmd)
	impactCmd.Flags().StringVar(&sourceAsset, "asset", "", "hypothetical source asset ID")
	impactCmd.Flags().IntVar(&maxDepth, "max-depth", 4, "maximum graph traversal depth")

	counterfactualCmd := &cobra.Command{
		Use:   "counterfactual",
		Short: "Simulate read-only defensive segmentation/trust improvements",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network counterfactual", "--format", err)
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network counterfactual", "--report/--import", err)
			}
			env = applyFilter(env)
			changes := []netsec.CounterfactualChange{
				{Kind: netsec.ChangeIsolateUnmanaged},
				{Kind: netsec.ChangeRestrictAdminTrust, AssetID: sourceAsset},
			}
			res := netsec.SimulateCounterfactual(env, sourceAsset, changes)
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Counterfactual: &res})
			}
			opt := viewOptions(c)
			exported := netsec.ExportCounterfactual(res, env, opt)
			lines := []string{exported.Summary}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(counterfactualCmd)
	counterfactualCmd.Flags().StringVar(&sourceAsset, "asset", "", "optional source asset ID for blast-radius comparison")

	var historyDir string
	discoverCmd := &cobra.Command{
		Use:   "discover",
		Short: "Passively observe locally cached neighbors, routes, and sockets",
		Long:  "Reads local interface, neighbor, routing and existing socket metadata. Never transmits discovery probes, never captures packets, and never authorizes assessment of a discovered device.",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network discover", "--format", err)
			}
			snap, err := collect(c.Context())
			if err != nil {
				return failure("COLLECTION_FAILED", "network discover", "local interfaces", err)
			}
			env := netsec.EnvironmentFromDiscovery(snap, snap.CollectedAt)
			if historyDir != "" {
				env, err = persistDiscovery(c.Context(), historyDir, output, env)
				if err != nil {
					return failure("STATE_INVALID", "network discover", "--history-dir", err)
				}
			}
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Summary: env.InventorySummary, Assets: env.Assets, Connections: env.Connections, SegmentationFindings: env.SegmentationFindings, MissingVisibility: env.MissingVisibilityHints})
			}
			opt := viewOptions(c)
			view := netsec.ExportEnvironment(env, opt)
			lines := []string{
				fmt.Sprintf("Passive discovery: assets=%d neighbors_unverified=%d connections=%d", view.InventorySummary.Total, max(0, view.InventorySummary.Total-1), len(env.Connections)),
				"Discovery does not enroll devices or authorize assessment.",
			}
			for _, a := range view.Assets {
				lines = append(lines, fmt.Sprintf("  %-24s class=%-20s state=%-16s enroll=%-10s source=%s", a.ID, a.Class, a.ClassificationState, a.Enrollment, a.EvidenceSource))
			}
			for _, h := range view.MissingVisibilityHints {
				lines = append(lines, "Visibility limit: "+h)
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	discoverCmd.Flags().StringVar(&historyDir, "history-dir", "", "retain private, pseudonymous observation times for up to 30 days")
	discoverCmd.Flags().StringVar(&format, "format", "terminal", "terminal, json, html, sarif, or secureobs")
	discoverCmd.Flags().StringVar(&output, "output", "", "write output to file path")
	discoverCmd.Flags().BoolVar(&includeTopology, "include-topology", false, "include detailed topology nodes/edges in exports (default: redacted)")

	devicesCmd := &cobra.Command{
		Use:   "devices",
		Short: "List device classifications, confidence, and assessment capability",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network devices", "--format", err)
			}
			var env netsec.Environment
			var err error
			if len(reportPaths) == 0 && len(importPaths) == 0 {
				snap, cerr := collect(c.Context())
				if cerr != nil {
					return failure("COLLECTION_FAILED", "network devices", "local interfaces", cerr)
				}
				env = netsec.EnvironmentFromDiscovery(snap, snap.CollectedAt)
			} else {
				env, err = loadEnvironment(reportPaths, importPaths)
				if err != nil {
					return failure("CONFIG_INVALID", "network devices", "--report/--import", err)
				}
			}
			env = applyFilter(env)
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{Summary: env.InventorySummary, Assets: env.Assets})
			}
			opt := viewOptions(c)
			view := netsec.ExportEnvironment(env, opt)
			var lines []string
			for _, a := range view.Assets {
				lines = append(lines, fmt.Sprintf("%-24s class=%-20s classification=%-16s assessment_capable=%t enroll=%s", a.ID, a.Class, a.ClassificationState, a.AssessmentCapable, a.Enrollment))
			}
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	addCommon(devicesCmd)

	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Explain discovery, authorization, and visibility limits",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := requireFormat(); err != nil {
				return failure("CONFIG_INVALID", "network doctor", "--format", err)
			}
			snap, err := collect(c.Context())
			if err != nil {
				return failure("COLLECTION_FAILED", "network doctor", "local interfaces", err)
			}
			env := netsec.EnvironmentFromDiscovery(snap, snap.CollectedAt)
			if format != "terminal" {
				return emitStructured(c, env, report.NetworkExport{MissingVisibility: env.MissingVisibilityHints, Summary: env.InventorySummary})
			}
			opt := viewOptions(c)
			lines := []string{
				"Passive discovery is enabled. Active probes and packet capture remain disabled.",
				fmt.Sprintf("Local interfaces: %d | Cached neighbors: %d | Routes: %d | Sockets: %d", len(snap.Interfaces), len(snap.Neighbors), len(snap.Routes), len(snap.Sockets)),
			}
			lines = append(lines, env.MissingVisibilityHints...)
			if opt.Interactive {
				return emitOut(c, tui.RenderNetworkView(lines, opt))
			}
			return emitOut(c, report.RenderNetworkTerminal(lines, opt))
		},
	}
	doctorCmd.Flags().StringVar(&format, "format", "terminal", "terminal, json, html, sarif, or secureobs")
	doctorCmd.Flags().StringVar(&output, "output", "", "write output to file path")
	doctorCmd.Flags().BoolVar(&includeTopology, "include-topology", false, "include detailed topology nodes/edges in exports (default: redacted)")

	root.AddCommand(inventoryCmd, postureCmd, topologyCmd, connectionsCmd, impactCmd, counterfactualCmd, discoverCmd, devicesCmd, doctorCmd)
	return root
}
