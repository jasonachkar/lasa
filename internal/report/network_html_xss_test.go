package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestRenderNetworkHTMLOfflineEscapingAndRedaction(t *testing.T) {
	xss := `<script>alert('xss')</script>`
	env := netsec.Environment{
		Schema:      netsec.NetworkReportSchema,
		Mode:        netsec.ModeOfflineCombined,
		GeneratedAt: time.Now().UTC(),
		Scope:       "test-lab",
		Assets: []netsec.Asset{
			{ID: xss, Class: netsec.AssetRouter, ClassificationState: netsec.ClassVerified, Enrollment: netsec.EnrollmentImported, EvidenceSource: "lab"},
			{ID: "nas-1", Class: netsec.AssetNAS, ClassificationState: netsec.ClassVerified, Enrollment: netsec.EnrollmentImported, EvidenceSource: "lab"},
		},
		Connections: []netsec.ConnectionRecord{
			{ID: "c1", SourceAssetID: xss, DestAssetID: "nas-1", Service: "telnet", State: netsec.ConnObserved, IsAdminPlane: true, TransportSecurity: netsec.EvVerifiedWeak},
		},
		SegmentationFindings: []netsec.SegmentationFinding{
			{RuleID: "LASA-XNET-SEG-0002", Severity: "critical", Title: xss, Detail: xss, Remediation: "isolate"},
		},
	}

	// Default redacted export must NOT include topology SVG.
	redacted, err := RenderNetworkHTML(env, NetworkHTMLOptions{IncludeTopology: false})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(redacted, []byte("<svg")) {
		t.Fatal("default export must redact detailed topology SVG unless explicitly opted in")
	}
	if bytes.Contains(redacted, []byte("<script>alert")) {
		t.Fatal("SECURITY REGRESSION: unescaped XSS script tag in network HTML report")
	}

	// Opt-in topology export renders inline SVG with zero external URLs and strict CSP.
	full, err := RenderNetworkHTML(env, NetworkHTMLOptions{IncludeTopology: true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(full)
	if !strings.Contains(s, "<svg") || !strings.Contains(s, "default-src 'none'") {
		t.Fatal("expected inline SVG and strict CSP in opt-in topology report")
	}
	if strings.Contains(s, "https://") || strings.Contains(s, "http://") {
		t.Fatal("offline HTML report must contain zero external HTTP/HTTPS URLs")
	}
	if strings.Contains(s, "<script>alert") {
		t.Fatal("SECURITY REGRESSION: unescaped XSS script tag in opt-in network HTML report")
	}
}
