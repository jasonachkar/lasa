//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/monitor/fim"
	"golang.org/x/sys/unix"
)

func TestMonitorFIMReassessProductionCallPath(t *testing.T) {
	// Plant a canonical sudoers.d path inside TempDir so filesystem.Collector
	// classifies it as kind="sudoers" and evaluates LASA-FS-003 live!
	root := t.TempDir()
	sudoDir := filepath.Join(root, "etc", "sudoers.d")
	if err := os.MkdirAll(sudoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sudoDir, "ops")
	if err := os.WriteFile(target, []byte("# fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(target, 0o600)

	var out, errOut bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{
			"monitor", "fim",
			"--paths", sudoDir,
			"--duration", "700ms",
			"--recursive",
			"--reassess",
		})
		errCh <- cmd.Execute()
	}()

	time.Sleep(150 * time.Millisecond)
	if err := unix.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("lasa monitor fim --reassess failed: %v (stderr=%s)", err, errOut.String())
	}

	var sum fim.Summary
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
		t.Fatalf("decode fim summary: %v\nout=%s", err, out.String())
	}
	if len(sum.Events) == 0 {
		t.Fatalf("expected live inotify event on chmod 0666, got %+v", sum)
	}
	if sum.Reassessment == nil || len(sum.Reassessment.EvaluatedIDs) == 0 {
		t.Fatalf("expected live targeted reassessment output, got %+v", sum.Reassessment)
	}
	foundFS002Fail := false
	for _, fid := range sum.Reassessment.FailedIDs {
		if fid == "LASA-FS-002" {
			foundFS002Fail = true
		}
	}
	if !foundFS002Fail {
		t.Fatalf("expected LASA-FS-002 in FailedIDs after chmod 0666 on %s, got %+v", target, sum.Reassessment)
	}
}

func TestFIMReassessmentBoundsUnassessedControlsOutOfScopeAndCancellation(t *testing.T) {
	authRoot := t.TempDir()
	outsideRoot := t.TempDir()
	outsideFile := filepath.Join(outsideRoot, "secret.conf")
	if err := os.WriteFile(outsideFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symEscape := filepath.Join(authRoot, "escape-link")
	if err := os.Symlink(outsideFile, symEscape); err != nil {
		t.Fatal(err)
	}

	// 1. >32 changed paths + out-of-root event + symlink escape + non-FS controls (SSH/AUTH/NET)
	var events []fim.Event
	for i := 0; i < 35; i++ {
		p := filepath.Join(authRoot, fmt.Sprintf("f-%02d.conf", i))
		_ = os.WriteFile(p, []byte("ok"), 0o600)
		events = append(events, fim.Event{
			Path:             p,
			ImpactedDomains:  []string{"filesystem", "ssh", "auth", "network"},
			ImpactedControls: []string{"LASA-FS-002", "LASA-SSH-001", "LASA-AUTH-001", "LASA-NET-001"},
		})
	}
	events = append(events,
		fim.Event{Path: outsideFile, ImpactedDomains: []string{"filesystem"}, ImpactedControls: []string{"LASA-FS-002"}},
		fim.Event{Path: symEscape, ImpactedDomains: []string{"filesystem"}, ImpactedControls: []string{"LASA-FS-002"}},
	)

	res := runFIMReassessment(context.Background(), []string{authRoot}, events, 5*time.Second)
	if !res.TruncatedPaths || res.OmittedPaths != 3 || res.AssessedPaths != 32 {
		t.Fatalf("expected TruncatedPaths=true OmittedPaths=3 AssessedPaths=32, got %+v", res)
	}
	if res.RejectedOutOfScope != 2 {
		t.Fatalf("expected RejectedOutOfScope=2 (outside path + symlink escape), got %+v", res)
	}
	if len(res.UnassessedControls) != 3 {
		t.Fatalf("expected 3 unassessed non-FS controls (SSH/AUTH/NET), got %+v", res.UnassessedControls)
	}
	for _, eid := range res.EvaluatedIDs {
		if !strings.HasPrefix(eid, "LASA-FS-") {
			t.Fatalf("non-filesystem control %q must NEVER appear in filesystem-only EvaluatedIDs", eid)
		}
	}

	// 2. Cancelled context MUST be preserved explicitly (not silently swallowed)!
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	cres := runFIMReassessment(cctx, []string{authRoot}, events[:1], 5*time.Second)
	if !cres.Cancelled || cres.Error == "" {
		t.Fatalf("expected Cancelled=true and non-empty Error on cancelled reassessment, got %+v", cres)
	}
}
