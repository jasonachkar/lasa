//go:build linux

package fim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBaselineCaptureReconcileAndHelpers(t *testing.T) {
	dir := t.TempDir()
	fContent := filepath.Join(dir, "content.conf")
	fMeta := filepath.Join(dir, "meta.conf")
	fInode := filepath.Join(dir, "inode.conf")
	fToSymlink := filepath.Join(dir, "tosym.conf")
	fHuge := filepath.Join(dir, "huge.bin")
	fSym := filepath.Join(dir, "link.conf")
	fFifo := filepath.Join(dir, "pipe.fifo")

	for _, f := range []string{fContent, fMeta, fInode, fToSymlink} {
		if err := os.WriteFile(f, []byte("aaaa\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Sparse file > maxHashFileBytes (32 MiB) exercises DigestSkippedReason without allocating disk blocks.
	hf, err := os.Create(fHuge)
	if err != nil {
		t.Fatal(err)
	}
	if err := hf.Truncate(maxHashFileBytes + 4096); err != nil {
		_ = hf.Close()
		t.Fatal(err)
	}
	_ = hf.Close()

	if err := os.Symlink(fContent, fSym); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fFifo, 0o600); err != nil {
		t.Fatal(err)
	}

	// Capture with default trust & maxFiles=0, plus a missing root to exercise WalkDir error path.
	missingRoot := filepath.Join(dir, "does-not-exist")
	base, err := CaptureBaseline([]string{dir, missingRoot}, "", 0)
	if err != nil {
		t.Fatalf("CaptureBaseline: %v", err)
	}
	if base.TrustSource != TrustLocalGenerated || base.Complete || len(base.Errors) == 0 {
		t.Fatalf("expected incomplete baseline with error for missing root, got %+v", base)
	}
	if _, ok := base.Entries[fSym]; ok {
		t.Fatal("symlink must not be included in baseline")
	}
	if _, ok := base.Entries[fFifo]; ok {
		t.Fatal("FIFO must not be included in baseline")
	}
	if base.Entries[fHuge].DigestSkippedReason != "exceeds_max_hash_bytes" {
		t.Fatalf("expected exceeds_max_hash_bytes on huge file, got %+v", base.Entries[fHuge])
	}

	// Capture clean complete baseline on dir only for detailed drift reconciliation.
	cleanBase, err := CaptureBaseline([]string{dir}, TrustUserApproved, 100)
	if err != nil || !cleanBase.Complete {
		t.Fatalf("expected complete baseline, got err=%v complete=%v", err, cleanBase.Complete)
	}

	// 1. Modify content in place (same inode, same size -> sha256 mismatch)
	if err := os.WriteFile(fContent, []byte("bbbb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 2. Modify metadata only (chmod)
	if err := os.Chmod(fMeta, 0o600); err != nil {
		t.Fatal(err)
	}
	// 3. Replace inode atomically
	tmpInode := filepath.Join(dir, ".inode.tmp")
	if err := os.WriteFile(tmpInode, []byte("aaaa\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpInode, fInode); err != nil {
		t.Fatal(err)
	}
	// 4. Replace regular file with symlink -> Lstat succeeds, skipped in cur -> integrity_unknown
	if err := os.Remove(fToSymlink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fMeta, fToSymlink); err != nil {
		t.Fatal(err)
	}

	rep, err := Reconcile(cleanBase, 100)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	kinds := map[string]string{}
	for _, d := range rep.Drifts {
		kinds[d.Path] = d.Kind
	}
	if kinds[fContent] != "modified_content" {
		t.Errorf("expected modified_content for %s, got %q", fContent, kinds[fContent])
	}
	if kinds[fMeta] != "modified_metadata" {
		t.Errorf("expected modified_metadata for %s, got %q", fMeta, kinds[fMeta])
	}
	if kinds[fInode] != "inode_replaced" {
		t.Errorf("expected inode_replaced for %s, got %q", fInode, kinds[fInode])
	}
	if kinds[fToSymlink] != "integrity_unknown" {
		t.Errorf("expected integrity_unknown for symlink-replaced file, got %q", kinds[fToSymlink])
	}
	if kinds[fHuge] != "integrity_unknown" {
		t.Errorf("expected integrity_unknown for unhashed huge file, got %q", kinds[fHuge])
	}

	// Size-changed drift without SHA256 (modify huge file size)
	if err := os.Truncate(fHuge, maxHashFileBytes+8192); err != nil {
		t.Fatal(err)
	}
	repSize, err := Reconcile(cleanBase, 100)
	if err != nil {
		t.Fatalf("Reconcile size change: %v", err)
	}
	foundSizeDrift := false
	for _, d := range repSize.Drifts {
		if d.Path == fHuge && d.Kind == "modified_content" && strings.Contains(d.Detail, "file size changed") {
			foundSizeDrift = true
		}
	}
	if !foundSizeDrift {
		t.Fatalf("expected file size changed drift on huge file, got %+v", repSize.Drifts)
	}

	// Unsupported baseline schema rejected
	if _, err := Reconcile(Baseline{Schema: "bad/v99"}, 10); err == nil {
		t.Fatal("expected unsupported baseline schema error")
	}

	// Missing SHA256 with empty DigestSkippedReason falls back to digest_unavailable
	eCopy := cleanBase.Entries[fMeta]
	eCopy.SHA256 = ""
	eCopy.DigestSkippedReason = ""
	if err := os.Chmod(fMeta, os.FileMode(eCopy.Mode)); err != nil {
		t.Fatal(err)
	}
	noHashBase := Baseline{
		Schema:   "lasa.fim-baseline/v1",
		Roots:    []string{dir},
		Complete: true,
		Entries:  map[string]BaselineEntry{fMeta: eCopy},
	}
	repNoHash, err := Reconcile(noHashBase, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundUnavail := false
	for _, d := range repNoHash.Drifts {
		if d.Path == fMeta && d.Kind == "integrity_unknown" && strings.Contains(d.Detail, "digest_unavailable") {
			foundUnavail = true
		}
	}
	if !foundUnavail {
		t.Fatalf("expected digest_unavailable drift, got %+v", repNoHash.Drifts)
	}

	// sha256RegularNoFollow rejects symlinks, directories, and FIFOs
	if _, err := sha256RegularNoFollow(fSym); err == nil {
		t.Fatal("expected symlink rejection in sha256RegularNoFollow")
	}
	if _, err := sha256RegularNoFollow(dir); err == nil {
		t.Fatal("expected directory rejection in sha256RegularNoFollow")
	}
	if _, err := sha256RegularNoFollow(fFifo); err == nil {
		t.Fatal("expected FIFO rejection in sha256RegularNoFollow")
	}

	// shortDigest, IsWithinAuthorizedRoots, IsFilesystemReassessableControl
	if shortDigest("1234567890abcdef") != "1234567890ab" || shortDigest("short") != "short" {
		t.Fatal("unexpected shortDigest output")
	}
	if IsWithinAuthorizedRoots("", []string{"/etc"}) || IsWithinAuthorizedRoots("/etc/passwd", nil) {
		t.Fatal("empty target or roots must return false")
	}
	if !IsWithinAuthorizedRoots("/etc/passwd", []string{" ", "/"}) {
		t.Fatal("root '/' should authorize absolute paths")
	}
	if IsWithinAuthorizedRoots("relative/path", []string{"/"}) {
		t.Fatal("root '/' should not authorize relative paths")
	}
	if IsWithinAuthorizedRoots("/etc/ssh2/foo", []string{"/etc/ssh"}) {
		t.Fatal("sibling prefix /etc/ssh2 must not match /etc/ssh")
	}
	if !IsFilesystemReassessableControl("LASA-FS-002") || IsFilesystemReassessableControl("LASA-SSH-001") {
		t.Fatal("unexpected IsFilesystemReassessableControl result")
	}
}

func TestMapPathToControlsScheduleAndCheckpoints(t *testing.T) {
	cases := []struct {
		path   string
		domain string
	}{
		{"/etc/ssh/sshd_config", "ssh"},
		{"/etc/sudoers.d/ops", "sudo"},
		{"/etc/passwd", "auth"},
		{"/etc/pam.d/sshd", "auth"},
		{"/etc/systemd/system/app.service", "services"},
		{"/etc/cron.d/backup", "persistence"},
		{"/etc/nftables.conf", "network"},
		{"/var/lib/dpkg/status", "packages"},
		{"/etc/sysctl.d/99-hardening.conf", "kernel"},
		{"/usr/bin/sudo", "integrity"},
		{"/opt/custom/file.conf", "filesystem"},
	}
	for _, tc := range cases {
		doms, ctrls := MapPathToControls(tc.path)
		if len(doms) == 0 || doms[0] != tc.domain || len(ctrls) == 0 {
			t.Errorf("MapPathToControls(%q) = %v, %v; want domain %q", tc.path, doms, ctrls, tc.domain)
		}
	}

	// ScheduleReassessment: empty events, pre-populated domains, timeout, cancellation, and error
	emptyRes, err := ScheduleReassessment(context.Background(), nil, 0, nil)
	if err != nil || emptyRes.EventCount != 0 {
		t.Fatalf("empty ScheduleReassessment: err=%v res=%+v", err, emptyRes)
	}
	resTimeout, err := ScheduleReassessment(context.Background(), []Event{
		{Path: "/tmp/x", ImpactedDomains: []string{"custom"}, ImpactedControls: []string{"LASA-FS-001"}},
	}, 10*time.Millisecond, func(ctx context.Context, _, _ []string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	if err == nil || !resTimeout.BudgetExhausted || resTimeout.Error == "" {
		t.Fatalf("expected budget exhausted on deadline, got err=%v res=%+v", err, resTimeout)
	}
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	resCancel, err := ScheduleReassessment(cctx, []Event{{Path: "/etc/passwd"}}, 0, func(ctx context.Context, _, _ []string) (string, error) {
		return "", ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || !resCancel.Cancelled {
		t.Fatalf("expected cancelled reassessment, got err=%v res=%+v", err, resCancel)
	}

	// SaveCheckpoint / LoadCheckpoint edge cases
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "file-not-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveCheckpoint(filepath.Join(blocker, "cp.json"), Checkpoint{Schema: "lasa.fim-checkpoint/v1"}); err == nil {
		t.Fatal("expected SaveCheckpoint failure when parent is a regular file")
	}
	if _, err := LoadCheckpoint(filepath.Join(tmp, "missing.json")); err == nil {
		t.Fatal("expected error loading missing checkpoint")
	}
	badJSON := filepath.Join(tmp, "bad.json")
	_ = os.WriteFile(badJSON, []byte("{not-json"), 0o600)
	if _, err := LoadCheckpoint(badJSON); err == nil {
		t.Fatal("expected error loading invalid JSON checkpoint")
	}
	badSchema := filepath.Join(tmp, "bad-schema.json")
	_ = os.WriteFile(badSchema, []byte(`{"schema":"wrong/v0"}`), 0o600)
	if _, err := LoadCheckpoint(badSchema); err == nil {
		t.Fatal("expected error loading unsupported checkpoint schema")
	}
	bigCP := filepath.Join(tmp, "big.json")
	_ = os.WriteFile(bigCP, bytes.Repeat([]byte("a"), maxCheckpointSize+10), 0o600)
	if _, err := LoadCheckpoint(bigCP); err == nil {
		t.Fatal("expected error loading oversized checkpoint")
	}
}

func TestWatchEdgeCasesInScopeDirRenameRootRemovalLimitsAndCheckpoints(t *testing.T) {
	// 1. Empty paths error
	if _, err := Watch(context.Background(), Options{}); err == nil {
		t.Fatal("expected error when no paths provided")
	}

	// 2. All paths unwatchable (symlink + missing) -> error
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	sym := filepath.Join(tmp, "sym")
	_ = os.Symlink(target, sym)
	if _, err := Watch(context.Background(), Options{
		Paths:    []string{sym, filepath.Join(tmp, "missing")},
		Duration: 100 * time.Millisecond,
	}); err == nil {
		t.Fatal("expected error when no paths can be watched")
	}

	// 3. Prior checkpoint with GapDetected + MaxWatches limit + checkpoint persistence failure
	limitDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(limitDir, "d1", "d2"), 0o755)
	priorCP := filepath.Join(t.TempDir(), "prior-gap.json")
	if err := SaveCheckpoint(priorCP, Checkpoint{
		Schema:      "lasa.fim-checkpoint/v1",
		GapDetected: true,
		GapReason:   "previous run overflowed",
	}); err != nil {
		t.Fatal(err)
	}
	sumLimit, err := Watch(context.Background(), Options{
		Paths:          []string{limitDir},
		Duration:       150 * time.Millisecond,
		Recursive:      true,
		MaxWatches:     1,
		CheckpointPath: priorCP,
	})
	if err != nil {
		t.Fatalf("Watch with MaxWatches=1 failed: %v", err)
	}
	if !sumLimit.GapDetected || sumLimit.Health == nil || sumLimit.Health.Healthy || !sumLimit.Health.PriorCheckpointFound {
		t.Fatalf("expected gap + unhealthy + prior checkpoint found, got sum=%+v health=%+v", sumLimit, sumLimit.Health)
	}

	// 4. In-scope directory rename with nested child + event coalescing + MaxEvents cap + checkpoint write error
	root := t.TempDir()
	dirA := filepath.Join(root, "dirA")
	nested := filepath.Join(dirA, "nested")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	cpBlocker := filepath.Join(t.TempDir(), "blocker")
	_ = os.WriteFile(cpBlocker, []byte("x"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	go func() {
		s, _ := Watch(ctx, Options{
			Paths:          []string{root},
			Duration:       3 * time.Second,
			Recursive:      true,
			MaxEvents:      6,
			CoalesceWindow: 250 * time.Millisecond,
			CheckpointPath: filepath.Join(cpBlocker, "cannot-write.json"),
		})
		done <- s
	}()

	time.Sleep(150 * time.Millisecond)
	// Rename dirA -> dirB within authorized root (remaps watches on dirA AND dirA/nested!)
	dirB := filepath.Join(root, "dirB")
	if err := os.Rename(dirA, dirB); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	// Write repeatedly to a file in the remapped nested dir to trigger coalescing
	nf := filepath.Join(dirB, "nested", "coalesce.txt")
	_ = os.WriteFile(nf, []byte("1"), 0o600)
	_ = os.WriteFile(nf, []byte("2"), 0o600)
	// Create enough distinct files to hit MaxEvents=6
	for i := 0; i < 8; i++ {
		_ = os.WriteFile(filepath.Join(root, "cap-"+string(rune('a'+i))+".txt"), []byte("x"), 0o600)
	}
	// Delete non-root watched subdir to trigger IN_IGNORED
	_ = os.RemoveAll(filepath.Join(dirB, "nested"))
	time.Sleep(200 * time.Millisecond)
	cancel()

	sum := <-done
	if !sum.EventCapHit || sum.Health == nil || !sum.Health.Backpressure || sum.Health.CheckpointError == "" {
		t.Fatalf("expected EventCapHit + Backpressure + CheckpointError, got sum=%+v health=%+v", sum, sum.Health)
	}

	// 5. Monitored root deletion triggers RootReplaced + GapDetected
	delRoot := filepath.Join(t.TempDir(), "ephemeral-root")
	if err := os.Mkdir(delRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan Summary, 1)
	go func() {
		s, _ := Watch(ctx2, Options{
			Paths:    []string{delRoot},
			Duration: 2 * time.Second,
		})
		done2 <- s
	}()
	time.Sleep(120 * time.Millisecond)
	_ = os.Remove(delRoot)
	time.Sleep(200 * time.Millisecond)
	cancel2()
	sumDel := <-done2
	if !sumDel.RootReplaced || !sumDel.GapDetected {
		t.Fatalf("expected RootReplaced + GapDetected when root is removed, got %+v", sumDel)
	}

	// 6. decodeMask covers all action flags
	all := decodeMask(unix.IN_CREATE | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_ATTRIB |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF)
	if len(all) != 9 {
		t.Fatalf("expected 9 decoded actions, got %v", all)
	}
}
