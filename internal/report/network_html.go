package report

import (
	"bytes"
	"fmt"
	"html/template"
	"math"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

// NetworkHTMLOptions controls offline environment HTML rendering.
// Detailed topology nodes and edges are redacted unless IncludeTopology is true.
type NetworkHTMLOptions struct {
	Impact          *netsec.CompromiseImpactReport
	Counterfactual  *netsec.CounterfactualResult
	IncludeTopology bool
}

type svgNode struct {
	ID         string
	Label      string
	Class      string
	Enrollment string
	X, Y       int
	Fill       string
}

type svgEdge struct {
	X1, Y1, X2, Y2 int
	Stroke         string
	Dash           string
	Label          string
}

// RenderNetworkHTML produces a 100% self-contained, offline, CSP-hardened HTML
// environment security report with inline SVG topology visualization, click-to-
// inspect details, printable executive summary, and strict XSS escaping.
func RenderNetworkHTML(env netsec.Environment, opts NetworkHTMLOptions) ([]byte, error) {
	opt := netsec.ExportOptions{IncludeTopology: opts.IncludeTopology}
	if opts.Impact != nil {
		r := netsec.ExportImpact(*opts.Impact, env, opt)
		opts.Impact = &r
	}
	if opts.Counterfactual != nil {
		r := netsec.ExportCounterfactual(*opts.Counterfactual, env, opt)
		opts.Counterfactual = &r
	}
	env = netsec.ExportEnvironment(env, opt)
	sum := netsec.SummarizePosture(env, netsec.PostureFilter{})

	var nodes []svgNode
	var edges []svgEdge
	pos := map[string][2]int{}

	if opts.IncludeTopology && len(env.Assets) > 0 {
		maxDraw := len(env.Assets)
		if maxDraw > 64 {
			maxDraw = 64
		}
		cx, cy, radius := 360, 210, 155
		for i := 0; i < maxDraw; i++ {
			a := env.Assets[i]
			angle := 2 * math.Pi * float64(i) / float64(maxDraw)
			x := cx + int(float64(radius)*math.Cos(angle))
			y := cy + int(float64(radius)*math.Sin(angle))
			pos[a.ID] = [2]int{x, y}
			fill := "#1e3a5f"
			if a.Enrollment == netsec.EnrollmentUnverified {
				fill = "#7c2d12"
			} else if a.Class == netsec.AssetFirewall || a.Class == netsec.AssetRouter {
				fill = "#14532d"
			}
			nodes = append(nodes, svgNode{
				ID:         Safe(a.ID),
				Label:      Safe(shortLabel(a.ID)),
				Class:      Safe(string(a.Class)),
				Enrollment: Safe(string(a.Enrollment)),
				X:          x, Y: y, Fill: fill,
			})
		}
		for _, c := range env.Connections {
			p1, ok1 := pos[c.SourceAssetID]
			p2, ok2 := pos[c.DestAssetID]
			if !ok1 || !ok2 {
				continue
			}
			stroke := "#64748b"
			dash := ""
			if c.State == netsec.ConnBlockedByPolicy {
				stroke = "#16a34a"
				dash = "5,5"
			} else if c.IsAdminPlane && c.TransportSecurity == netsec.EvVerifiedWeak {
				stroke = "#dc2626"
			}
			edges = append(edges, svgEdge{
				X1: p1[0], Y1: p1[1], X2: p2[0], Y2: p2[1],
				Stroke: stroke, Dash: dash, Label: Safe(c.Service),
			})
		}
	}

	tmpl := template.Must(template.New("net").Funcs(template.FuncMap{
		"safe": func(s string) string { return domain.ScrubText(Safe(s)) },
	}).Parse(networkReportTemplate))

	data := struct {
		Impact          *netsec.CompromiseImpactReport
		Counterfactual  *netsec.CounterfactualResult
		Env             netsec.Environment
		Summary         netsec.EnvironmentPostureSummary
		IncludeTopology bool
		Nodes           []svgNode
		Edges           []svgEdge
	}{
		Impact: opts.Impact, Counterfactual: opts.Counterfactual, Env: env, Summary: sum, IncludeTopology: opts.IncludeTopology, Nodes: nodes, Edges: edges,
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render network HTML: %w", err)
	}
	if err := rejectSensitiveExport(buf.Bytes(), "network HTML"); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func shortLabel(s string) string {
	s = strings.TrimPrefix(s, "host:")
	if len(s) > 18 {
		return s[:17] + "…"
	}
	return s
}

const networkReportTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LASA Network Environment Posture Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0; }
  h1, h2 { margin: 0 0 8px; }
  .muted { color: #94a3b8; font-size: 0.9rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 16px 0 24px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }
  .kpi { font-size: 1.6rem; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 0.9rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; }
  th { color: #94a3b8; font-weight: 600; }
  .sev-critical { color: #f87171; font-weight: 700; }
  .sev-high { color: #fb923c; font-weight: 600; }
  .sev-medium { color: #facc15; }
  svg { width: 100%; max-width: 740px; background: #0b1220; border: 1px solid #334155; border-radius: 8px; }
  .node { cursor: pointer; }
  #inspector { margin-top: 8px; padding: 10px; background: #1e293b; border-radius: 6px; border: 1px solid #334155; min-height: 24px; }
  @media print { body { background: #fff; color: #000; } .card, svg, #inspector { background: #fff; border-color: #cbd5e1; } }
</style>
</head>
<body>
<h1>LASA Network Environment Posture Report</h1>
<p class="muted">Mode: {{safe (printf "%s" .Env.Mode)}} · Scope: {{safe .Env.Scope}} · Offline self-contained report (zero external requests)</p>
<div class="grid">
  <div class="card"><div class="muted">Total Assets</div><div class="kpi">{{.Summary.TotalAssets}}</div><div class="muted">Enrolled: {{.Summary.EnrolledAssets}} · Unverified: {{.Summary.UnverifiedAssets}}</div></div>
  <div class="card"><div class="muted">Host and device coverage</div><div class="kpi">{{printf "%.1f%%" .Summary.ConclusiveCoveragePct}}</div><div class="muted">Host · Pass {{.Summary.HostControlsPassed}} / Fail {{.Summary.HostControlsFailed}} / Unknown {{.Summary.HostControlsUnknown}}</div><div class="muted">Device · Pass {{.Summary.DeviceControlsPassed}} / Fail {{.Summary.DeviceControlsFailed}} / Unknown {{.Summary.DeviceControlsUnknown}}</div><div class="muted">Errors {{.Summary.Errors}} · Not assessed {{.Summary.NotAssessed}} · Not applicable {{.Summary.NotApplicable}}</div></div>
  <div class="card"><div class="muted">Segmentation Findings</div><div class="kpi">{{.Summary.SegmentationCritical}}C / {{.Summary.SegmentationHigh}}H / {{.Summary.SegmentationMedium}}M</div><div class="muted">Stale assets: {{.Summary.StaleAssets}}</div></div>
  <div class="card"><div class="muted">Risk Prioritization Index</div><div class="kpi">{{.Summary.RiskPrioritizationIdx}}/100</div><div class="muted">Not a compromise probability</div></div>
</div>

{{if .IncludeTopology}}
<h2>Interactive Topology</h2>
<svg viewBox="0 0 720 420" role="img" aria-label="Network topology diagram">
  {{range .Edges}}<line x1="{{.X1}}" y1="{{.Y1}}" x2="{{.X2}}" y2="{{.Y2}}" stroke="{{.Stroke}}" stroke-width="2" {{if .Dash}}stroke-dasharray="{{.Dash}}"{{end}}><title>{{safe .Label}}</title></line>{{end}}
  {{range .Nodes}}<g class="node" data-id="{{.ID}}" data-class="{{.Class}}" data-enroll="{{.Enrollment}}"><circle cx="{{.X}}" cy="{{.Y}}" r="22" fill="{{.Fill}}" stroke="#94a3b8" stroke-width="1.5"/><text x="{{.X}}" y="{{.Y}}" dy="35" text-anchor="middle" fill="#e2e8f0" font-size="11">{{.Label}}</text></g>{{end}}
</svg>
<div id="inspector" class="muted">Click any node in the topology diagram to inspect classification and enrollment status.</div>
<script>
document.querySelectorAll('.node').forEach(function(n){
  n.addEventListener('click', function(){
    var el = document.getElementById('inspector');
    el.textContent = 'Asset: ' + n.dataset.id + ' | Class: ' + n.dataset.class + ' | Enrollment: ' + n.dataset.enroll;
  });
});
</script>
{{else}}
<p class="muted">Detailed topology diagram redacted by default. Re-run with <code>--include-topology</code> to render nodes and connection edges.</p>
{{end}}

{{if .Env.Truncated}}<p role="alert">{{safe .Env.TruncationReason}}</p>{{end}}
<p>Host results include {{.Summary.HostControlsPassed}} passed, {{.Summary.HostControlsFailed}} failed and {{.Summary.HostControlsUnknown}} unknown. Across hosts and devices, {{.Summary.Errors}} returned errors, {{.Summary.NotAssessed}} were excluded and {{.Summary.NotApplicable}} did not apply.</p>
{{with .Impact}}<h2>Hypothetical impact</h2>
<p>{{safe .Disclaimer}}</p>
<p>Strong dependencies {{.StrongCount}} · Conditional {{.ConditionalCnt}} · Protected {{.ProtectedCount}} · Unknown {{.UnknownCount}}</p>
{{if .Truncated}}<p role="alert">{{safe .TruncationReason}}</p>{{end}}
<table><thead><tr><th>Asset</th><th>Hops</th><th>Assessment</th><th>Action</th></tr></thead><tbody>
{{range .Affected}}<tr><td>{{safe .AssetID}}</td><td>{{.HopDepth}}</td><td>{{.Tier}}</td><td>{{safe .DefensiveAction}}</td></tr>{{else}}<tr><td colspan="4">No affected assets in this view.</td></tr>{{end}}
</tbody></table>{{end}}
{{with .Counterfactual}}<h2>Simulated changes</h2><p>{{safe .Summary}}</p><p>Findings before {{.BeforeFindingsCount}} · Findings after {{.AfterFindingsCount}}</p>{{end}}
{{if .Env.CrossAssetResults}}<h2>Cross-asset assessments</h2>
<table><thead><tr><th>Control</th><th>Outcome</th><th>Evidence</th></tr></thead><tbody>
{{range .Env.CrossAssetResults}}<tr><td><code>{{safe .ControlID}}</code></td><td>{{.Status}}</td><td>{{safe .Reason}}</td></tr>{{end}}
</tbody></table>{{end}}
<h2>Segmentation &amp; Trust Findings ({{len .Env.SegmentationFindings}})</h2>
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Detail</th><th>Remediation</th></tr></thead>
<tbody>
{{range .Env.SegmentationFindings}}<tr><td class="sev-{{safe .Severity}}">{{safe .Severity}}</td><td><code>{{safe .RuleID}}</code></td><td>{{safe .Title}}</td><td>{{safe .Detail}}</td><td>{{safe .Remediation}}</td></tr>{{else}}<tr><td colspan="5" class="muted">No segmentation findings recorded.</td></tr>{{end}}
</tbody>
</table>

<h2>Asset Inventory ({{len .Env.Assets}})</h2>
<table>
<thead><tr><th>ID</th><th>Class</th><th>Classification</th><th>Enrollment</th><th>Source</th></tr></thead>
<tbody>
{{range .Env.Assets}}<tr><td><code>{{safe .ID}}</code></td><td>{{safe (printf "%s" .Class)}}</td><td>{{safe (printf "%s" .ClassificationState)}}</td><td>{{safe (printf "%s" .Enrollment)}}</td><td>{{safe .EvidenceSource}}</td></tr>{{end}}
</tbody>
</table>

{{if .Env.MissingVisibilityHints}}
<h2>Visibility Limitations</h2>
<ul>{{range .Env.MissingVisibilityHints}}<li>{{safe .}}</li>{{end}}</ul>
{{end}}
</body>
</html>`
