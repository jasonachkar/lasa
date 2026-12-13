//go:build linux

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
