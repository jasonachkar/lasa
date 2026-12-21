//go:build darwin

package darwin

import (
	"context"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func TestLiveNativeMacOSCollectors(t *testing.T) {
	live, err := darwinplat.NewLiveHost()
	if err != nil {
		t.Fatalf("NewLiveHost failed: %v", err)
	}
	sys, err := live.Sysctl()
	if err != nil {
		t.Fatalf("Sysctl failed: %v", err)
	}
	if sys.OSProductVersion == "" || sys.Machine == "" {
		t.Fatalf("expected live macOS sysctl info, got %+v", sys)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	snap := runAllCollectors(ctx, live, live.HostID())
	if snap.Platform == nil || snap.Platform.DistroID != "macos" {
		t.Fatalf("expected live PlatformInfo for macos, got %+v", snap.Platform)
	}
	if len(snap.Processes) == 0 {
		t.Fatalf("expected live running processes from KERN_PROC_ALL sysctl")
	}
	if len(snap.Mounts) == 0 {
		t.Fatalf("expected live mounts from getfsstat")
	}
	if len(snap.Observations) < 150 {
		t.Fatalf("expected comprehensive macOS observations, got %d", len(snap.Observations))
	}

	// Build full Darwin trust graph with strict provenance validation.
	if _, err := graph.BuildDarwin(&snap); err != nil {
		t.Fatalf("graph.BuildDarwin failed on live macOS host: %v", err)
	}
	if len(snap.Graph.Nodes) == 0 {
		t.Fatalf("expected non-empty live Darwin trust graph")
	}

	// Run full 252-control macOS assessment catalog against live snapshot.
	results, assess, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "macos-developer"})
	if assess.TotalControls == 0 {
		t.Fatalf("expected non-zero controls evaluated")
	}
	var macPass, macFail, macUnk, macNA int
	for _, r := range results {
		if r.Domain != "" && len(r.Domain) >= 5 && r.Domain[:5] == "macos" {
			switch r.Status {
			case domain.ControlPass:
				macPass++
			case domain.ControlFail:
				macFail++
			case domain.ControlUnknown:
				macUnk++
			case domain.ControlNotApplicable:
				macNA++
			}
		}
	}
	t.Logf("Live macOS (%s %s %s): observations=%d processes=%d files=%d packages=%d graph_nodes=%d graph_edges=%d | macOS controls: PASS=%d FAIL=%d UNKNOWN=%d NA=%d",
		sys.OSProductVersion, sys.OSVersion, sys.Machine,
		len(snap.Observations), len(snap.Processes), len(snap.Files), len(snap.Packages),
		len(snap.Graph.Nodes), len(snap.Graph.Edges),
		macPass, macFail, macUnk, macNA)

	if macPass == 0 {
		t.Fatalf("expected at least some live macOS controls to PASS (e.g., OS supported, SSV sealed, XProtect installed)")
	}
}
