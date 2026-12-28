package netsec

import "testing"

func TestClassifyMACOrHostnameAloneNeverVerified(t *testing.T) {
	mac := ClassifyAsset([]ClassificationSignal{{Kind: "mac_vendor", Value: "Cisco", Weight: 1}}, false)
	if mac.State == ClassVerified || mac.Class != AssetRouter {
		t.Fatalf("MAC vendor alone must stay unverified inference: %+v", mac)
	}
	if mac.State != ClassLowConfidence {
		t.Fatalf("MAC-only classification should be low confidence, got %s", mac.State)
	}
	host := ClassifyAsset([]ClassificationSignal{{Kind: "hostname", Value: "office-printer", Weight: 1}}, false)
	if host.State == ClassVerified || host.Class != AssetPrinter {
		t.Fatalf("hostname alone must stay unverified: %+v", host)
	}
}

func TestClassifyEnrolledReportCanVerifyHostClass(t *testing.T) {
	got := ClassifyAsset([]ClassificationSignal{{Kind: "enrolled_report", Value: "linux server", Weight: 4}}, true)
	if got.State != ClassVerified || got.Class != AssetLinuxServer {
		t.Fatalf("enrolled verified report should verify class: %+v", got)
	}
}

func TestClassifyConflictingSignalsStayConflicting(t *testing.T) {
	got := ClassifyAsset([]ClassificationSignal{
		{Kind: "hostname", Value: "office-printer", Weight: 2},
		{Kind: "mac_vendor", Value: "Cisco", Weight: 2},
	}, false)
	if got.State != ClassConflicting {
		t.Fatalf("expected conflicting classification, got %+v", got)
	}
}

func TestHighConfidenceRouterIsNotAssessment(t *testing.T) {
	got := ClassifyAsset([]ClassificationSignal{
		{Kind: "gateway", Value: "default-gateway", Weight: 3},
		{Kind: "interface_role", Value: "router", Weight: 2},
	}, false)
	if got.Class != AssetRouter || got.State != ClassHighConfidence {
		t.Fatalf("expected high-confidence router inference, got %+v", got)
	}
}
