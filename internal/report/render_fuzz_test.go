package report

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func FuzzReportRendering(f *testing.F) {
	f.Add(`{"schema":"lasa.report/v1","scan_id":"scan","host":{"id":"host"},"observations":[{"id":"o","subject":"host","key":"test","state":"observed","value":"<script>alert(1)</script>"}],"graph":{"nodes":[{"id":"host"}],"edges":[]}}`)
	f.Add(`{"schema":"lasa.report/v1","scan_id":"scan","host":{"id":"host"},"findings":[{"id":"f","title":"esc","severity":"high","subject":"host"}]}`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<20 {
			return
		}
		snapshot, err := Decode([]byte(raw))
		if err != nil {
			return
		}
		for _, format := range []string{"json", "terminal", "html", "sarif", "cyclonedx", "secureobs"} {
			_, _ = Render(snapshot, format)
		}
	})
}

func FuzzNetworkReportRendering(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.network.report/v1","source":"fuzz","scope":"lab","assets":[{"id":"a1","class":"router"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			return
		}
		imp, err := netsec.ParseTopologyImport(raw)
		if err != nil {
			return
		}
		env := netsec.CombineOfflineReports(nil, []netsec.TopologyImport{imp}, time.Unix(1, 0).UTC())
		_, _ = RenderNetworkJSON(env, false, false, NetworkExport{})
		_, _ = RenderNetworkJSON(env, true, false, NetworkExport{})
		_, _ = RenderNetworkHTML(env, NetworkHTMLOptions{})
		_, _ = RenderNetworkHTML(env, NetworkHTMLOptions{IncludeTopology: true})
		_, _ = RenderNetworkSARIF(env, false)
		_, _ = RenderSecureObsNetworkJSON(env, false)
		_ = RenderNetworkTerminal([]string{string(raw)}, netsec.ExportOptions{})
	})
}
