package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/jasonachkar/lasa/internal/storage"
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
		// Release local process, package, file and evidence graphs after validation.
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

func networkCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "network",
		Short: "Passive local and offline multi-asset network security posture analysis",
		Long:  "Analyzes host exposure, asset inventory, device capabilities, connection security, topology/segmentation, hypothetical compromise impact, and counterfactual defensive changes strictly from local snapshots or explicitly imported offline files. Never performs active network scanning.",
	}

	var reportPaths, importPaths []string
	var format, output, sourceAsset string
	var includeTopology bool
	var maxDepth int

	addCommon := func(cmd *cobra.Command) {
		cmd.Flags().StringArrayVar(&reportPaths, "report", nil, "LASA host JSON report file(s) to include")
		cmd.Flags().StringArrayVar(&importPaths, "import", nil, "authorized offline topology/device-export JSON file(s)")
		cmd.Flags().StringVar(&format, "format", "terminal", "terminal, json, or html")
		cmd.Flags().StringVar(&output, "output", "", "write output to file path")
		cmd.Flags().BoolVar(&includeTopology, "include-topology", false, "include detailed topology nodes/edges in exports (default: redacted)")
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

	inventoryCmd := &cobra.Command{
		Use:   "inventory",
		Short: "List inventoried hosts, network devices, classification confidence, and conflicts",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network inventory", "--report/--import", err)
			}
			if format == "json" {
				raw, err := json.MarshalIndent(map[string]any{"schema": netsec.NetworkReportSchema, "mode": env.Mode, "summary": env.InventorySummary, "assets": env.Assets}, "", "  ")
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Mode: %s | Total assets: %d | Stale: %d | Conflicts: %d\n", env.Mode, env.InventorySummary.Total, env.InventorySummary.StaleCount, env.InventorySummary.ConflictCount)
			for _, a := range env.Assets {
				fmt.Fprintf(&sb, "  %-24s class=%-20s state=%-9s enroll=%-10s source=%s\n", report.Safe(a.ID), a.Class, a.ClassificationState, a.Enrollment, report.Safe(a.EvidenceSource))
			}
			return emitOut(c, []byte(sb.String()))
		},
	}
	addCommon(inventoryCmd)

	postureCmd := &cobra.Command{
		Use:   "posture",
		Short: "Summarize multi-level environment posture, coverage, and risk index",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network posture", "--report/--import", err)
			}
			if format == "html" {
				raw, err := report.RenderNetworkHTML(env, report.NetworkHTMLOptions{IncludeTopology: includeTopology})
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			sum := netsec.SummarizePosture(env, netsec.PostureFilter{})
			if format == "json" {
				raw, err := json.MarshalIndent(map[string]any{"schema": netsec.NetworkReportSchema, "posture": sum, "segmentation_findings": env.SegmentationFindings, "missing_visibility": env.MissingVisibilityHints}, "", "  ")
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Mode: %s | Assets: %d (enrolled=%d, unverified=%d, stale=%d)\n", sum.Mode, sum.TotalAssets, sum.EnrolledAssets, sum.UnverifiedAssets, sum.StaleAssets)
			fmt.Fprintf(&sb, "Device controls: pass=%d fail=%d unknown=%d (conclusive=%.1f%%)\n", sum.DeviceControlsPassed, sum.DeviceControlsFailed, sum.DeviceControlsUnknown, sum.ConclusiveCoveragePct)
			fmt.Fprintf(&sb, "Segmentation findings: critical=%d high=%d medium=%d | RPI=%d/100 (not compromise probability)\n", sum.SegmentationCritical, sum.SegmentationHigh, sum.SegmentationMedium, sum.RiskPrioritizationIdx)
			for _, h := range env.MissingVisibilityHints {
				fmt.Fprintf(&sb, "Visibility limit: %s\n", report.Safe(h))
			}
			return emitOut(c, []byte(sb.String()))
		},
	}
	addCommon(postureCmd)

	topologyCmd := &cobra.Command{
		Use:   "topology",
		Short: "Inspect typed network topology, segments, and segmentation risks",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network topology", "--report/--import", err)
			}
			if format == "html" {
				raw, err := report.RenderNetworkHTML(env, report.NetworkHTMLOptions{IncludeTopology: includeTopology})
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			if format == "json" {
				if !includeTopology {
					env.Connections = nil
					env.Relationships = nil
				}
				raw, err := json.MarshalIndent(env, "", "  ")
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Segments: %d | Connections: %d | Trust relationships: %d | Findings: %d\n", len(env.Segments), len(env.Connections), len(env.Relationships), len(env.SegmentationFindings))
			for _, f := range env.SegmentationFindings {
				fmt.Fprintf(&sb, "  [%s] %s: %s\n", strings.ToUpper(f.Severity), f.RuleID, report.Safe(f.Title))
			}
			return emitOut(c, []byte(sb.String()))
		},
	}
	addCommon(topologyCmd)

	connectionsCmd := &cobra.Command{
		Use:   "connections",
		Short: "List observed/configured/potential connections with independent security dimensions",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network connections", "--report/--import", err)
			}
			if format == "json" {
				raw, err := json.MarshalIndent(map[string]any{"schema": netsec.NetworkReportSchema, "connections": env.Connections}, "", "  ")
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			var sb strings.Builder
			for _, conn := range env.Connections {
				fmt.Fprintf(&sb, "%s -> %s [%s] state=%s transport=%s auth=%s iso=%s\n",
					report.Safe(conn.SourceAssetID), report.Safe(conn.DestAssetID), report.Safe(conn.Service),
					conn.State, conn.TransportSecurity, conn.EndpointAuth, conn.Isolation)
			}
			if len(env.Connections) == 0 {
				sb.WriteString("No connections recorded in supplied offline inputs.\n")
			}
			return emitOut(c, []byte(sb.String()))
		},
	}
	addCommon(connectionsCmd)

	impactCmd := &cobra.Command{
		Use:   "impact",
		Short: "Read-only hypothetical compromise-impact analysis across authorized assets",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if sourceAsset == "" {
				return failure("CONFIG_INVALID", "network impact", "--asset", fmt.Errorf("--asset <asset_id> is required"))
			}
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network impact", "--report/--import", err)
			}
			rep, err := netsec.AnalyzeCompromiseImpact(env, sourceAsset, netsec.ImpactOptions{MaxDepth: maxDepth})
			if err != nil {
				return failure("CONFIG_INVALID", "network impact", "--asset", err)
			}
			if format == "json" {
				raw, err := json.MarshalIndent(rep, "", "  ")
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "HYPOTHETICAL DEFENSIVE IMPACT (source=%s)\n%s\n", report.Safe(rep.SourceAssetID), rep.Disclaimer)
			fmt.Fprintf(&sb, "Strong=%d Conditional=%d Protected=%d Unknown=%d\n", rep.StrongCount, rep.ConditionalCnt, rep.ProtectedCount, rep.UnknownCount)
			for _, a := range rep.Affected {
				fmt.Fprintf(&sb, "  [hop %d] %-20s tier=%-24s action=%s\n", a.HopDepth, report.Safe(a.AssetID), a.Tier, report.Safe(a.DefensiveAction))
			}
			return emitOut(c, []byte(sb.String()))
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
			env, err := loadEnvironment(reportPaths, importPaths)
			if err != nil {
				return failure("CONFIG_INVALID", "network counterfactual", "--report/--import", err)
			}
			changes := []netsec.CounterfactualChange{
				{Kind: netsec.ChangeIsolateUnmanaged},
				{Kind: netsec.ChangeRestrictAdminTrust, AssetID: sourceAsset},
			}
			res := netsec.SimulateCounterfactual(env, sourceAsset, changes)
			if format == "json" {
				raw, err := json.MarshalIndent(res, "", "  ")
				if err != nil {
					return err
				}
				return emitOut(c, raw)
			}
			return emitOut(c, []byte(res.Summary+"\n"))
		},
	}
	addCommon(counterfactualCmd)
	counterfactualCmd.Flags().StringVar(&sourceAsset, "asset", "", "optional source asset ID for blast-radius comparison")

	root.AddCommand(inventoryCmd, postureCmd, topologyCmd, connectionsCmd, impactCmd, counterfactualCmd)
	return root
}
