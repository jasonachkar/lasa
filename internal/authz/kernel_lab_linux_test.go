//go:build linux

package authz

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNativeKernelAuthorizationOracle is LASA's disposable native Linux kernel
// authorization verification laboratory. When running with UID 0 inside a
// disposable Linux container or VM, it creates synthetic files, directories,
// sticky bits, ancestor search restrictions, and (when filesystem supports it)
// real POSIX ACL xattrs, drops thread-local fsuid/fsgid via setfsuid/setfsgid,
// executes real kernel open/unlink/rename syscalls as the ground-truth oracle,
// and asserts ZERO discrepancies between LASA's authz model and Linux kernel
// enforcement.
func TestNativeKernelAuthorizationOracle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native kernel fsuid/chown oracle requires disposable root container/VM (euid 0)")
	}
	// Create lab under /tmp so every ancestor directory (/, /tmp) is world-searchable (0755/1777).
	labDir, err := os.MkdirTemp("/tmp", "lasa-authz-oracle-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(labDir) }()
	if err := os.Chmod(labDir, 0o755); err != nil {
		t.Fatal(err)
	}

	const (
		uidAlice = 10001
		gidAlice = 10001
		uidBob   = 10002
		gidBob   = 10002
	)

	alice := Subject{
		RealUID: uidAlice, EffectiveUID: uidAlice, SavedUID: uidAlice, FSUID: uidAlice, HasFSUID: true,
		RealGID: gidAlice, EffectiveGID: gidAlice, SavedGID: gidAlice, FSGID: gidAlice, HasFSGID: true,
	}
	bob := Subject{
		RealUID: uidBob, EffectiveUID: uidBob, SavedUID: uidBob, FSUID: uidBob, HasFSUID: true,
		RealGID: gidBob, EffectiveGID: gidBob, SavedGID: gidBob, FSGID: gidBob, HasFSGID: true,
	}

	// Helper: build exact FileMeta + ancestor chain from live kernel stat/xattr.
	statMeta := func(p string) (FileMeta, []FileMeta) {
		t.Helper()
		readOne := func(pathStr string) FileMeta {
			var st unix.Stat_t
			if err := unix.Lstat(pathStr, &st); err != nil {
				t.Fatalf("lstat %s: %v", pathStr, err)
			}
			m := FileMeta{
				Path:     pathStr,
				IsDir:    st.Mode&unix.S_IFMT == unix.S_IFDIR,
				Mode:     st.Mode & 0o7777,
				UID:      st.Uid,
				GID:      st.Gid,
				ACLKnown: true,
			}
			buf := make([]byte, 4096)
			if n, xe := unix.Getxattr(pathStr, "system.posix_acl_access", buf); xe == nil && n > 0 {
				if entries, pe := ParsePOSIXACLXattr(buf[:n], false); pe == nil {
					m.ExtendedACLPresent = true
					m.ACL = entries
				}
			}
			return m
		}
		target := readOne(p)
		var ancestors []FileMeta
		for _, anc := range parentDirs(filepath.Clean(p)) {
			ancestors = append(ancestors, readOne(anc))
		}
		return target, ancestors
	}

	// Helper: run a kernel syscall probe under exact thread-local fsuid/fsgid with
	// zero effective capabilities (via prctl or fsuid drop; Linux automatically
	// drops fs capabilities when fsuid transitions from 0 -> non-zero!).
	asFSUser := func(uid, gid int, fn func() error) error {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Switch fsgid before fsuid while privileged.
		_ = unix.Setfsgid(gid)
		_ = unix.Setfsuid(uid)
		// Verify kernel actually switched fsuid (setfsuid(-1) returns current fsuid).
		gotUID, _, _ := unix.Syscall(unix.SYS_SETFSUID, ^uintptr(0), 0, 0)
		if int(gotUID) != uid {
			_ = unix.Setfsuid(0)
			_ = unix.Setfsgid(0)
			t.Skipf("kernel refused setfsuid(%d) (got %d); skipping fsuid oracle in this environment", uid, gotUID)
		}
		res := fn()
		_ = unix.Setfsuid(0)
		_ = unix.Setfsgid(0)
		return res
	}

	kernelCanOpen := func(uid, gid int, pathStr string, flags int) bool {
		err := asFSUser(uid, gid, func() error {
			fd, e := unix.Open(pathStr, flags|unix.O_CLOEXEC, 0)
			if e != nil {
				return e
			}
			_ = unix.Close(fd)
			return nil
		})
		return err == nil
	}

	// Case 1: Owner-denied 0064 (owner=0, group=6, other=4) -> kernel MUST deny alice, allow bob read
	f1 := filepath.Join(labDir, "owner-locked")
	if err := os.WriteFile(f1, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(f1, uidAlice, gidBob); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f1, 0o0064); err != nil {
		t.Fatal(err)
	}

	// Case 2: Non-searchable parent directory (0700 root) hiding 0644 file
	secretDir := filepath.Join(labDir, "secret-dir")
	if err := os.Mkdir(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f2 := filepath.Join(secretDir, "world-readable")
	if err := os.WriteFile(f2, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Case 3: Group-writable file owned by root:gidAlice (0660)
	f3 := filepath.Join(labDir, "group-rw")
	if err := os.WriteFile(f3, []byte("x"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(f3, 0, gidAlice); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f3, 0o660); err != nil {
		t.Fatal(err)
	}

	// Case 4: Real POSIX ACL xattr (named user:alice rw- masked by r-- -> read ALLOW, write DENY)
	f4 := filepath.Join(labDir, "acl-masked")
	if err := os.WriteFile(f4, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	aclBytes := EncodePOSIXACLXattr([]ACLEntry{
		{Tag: ACLUserObj, Perms: 0o6},
		{Tag: ACLUser, ID: uidAlice, Perms: 0o6},
		{Tag: ACLGroupObj, Perms: 0o0},
		{Tag: ACLMask, Perms: 0o4},
		{Tag: ACLOther, Perms: 0o0},
	})
	aclSupported := unix.Setxattr(f4, "system.posix_acl_access", aclBytes, 0) == nil

	cases := []struct {
		name    string
		path    string
		subject Subject
		uid     int
		gid     int
		mode    AccessMode
		flags   int
	}{
		{"owner_0064_alice_read", f1, alice, uidAlice, gidAlice, AccessRead, unix.O_RDONLY},
		{"owner_0064_bob_read", f1, bob, uidBob, gidBob, AccessRead, unix.O_RDONLY},
		{"owner_0064_bob_write", f1, bob, uidBob, gidBob, AccessWrite, unix.O_WRONLY},
		{"hidden_dir_alice_read", f2, alice, uidAlice, gidAlice, AccessRead, unix.O_RDONLY},
		{"group_rw_alice_read", f3, alice, uidAlice, gidAlice, AccessRead, unix.O_RDONLY},
		{"group_rw_alice_write", f3, alice, uidAlice, gidAlice, AccessWrite, unix.O_WRONLY},
		{"group_rw_bob_read", f3, bob, uidBob, gidBob, AccessRead, unix.O_RDONLY},
	}
	if aclSupported {
		cases = append(cases,
			struct {
				name    string
				path    string
				subject Subject
				uid     int
				gid     int
				mode    AccessMode
				flags   int
			}{"acl_masked_alice_read", f4, alice, uidAlice, gidAlice, AccessRead, unix.O_RDONLY},
			struct {
				name    string
				path    string
				subject Subject
				uid     int
				gid     int
				mode    AccessMode
				flags   int
			}{"acl_masked_alice_write", f4, alice, uidAlice, gidAlice, AccessWrite, unix.O_WRONLY},
			struct {
				name    string
				path    string
				subject Subject
				uid     int
				gid     int
				mode    AccessMode
				flags   int
			}{"acl_masked_bob_read", f4, bob, uidBob, gidBob, AccessRead, unix.O_RDONLY},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta, ancs := statMeta(tc.path)
			var dec Decision
			if tc.mode == AccessRead {
				dec = CanRead(tc.subject, meta, ancs)
			} else {
				dec = CanWrite(tc.subject, meta, ancs)
			}
			actualAllow := kernelCanOpen(tc.uid, tc.gid, tc.path, tc.flags)
			modeledAllow := dec.Outcome == OutcomeAllow
			if modeledAllow != actualAllow {
				t.Fatalf("ORACLE DISCREPANCY on %s: modeled=%s (%s) vs kernel_allow=%t", tc.name, dec.Outcome, dec.Reason, actualAllow)
			}
		})
	}

	// Case 5: Sticky-bit directory unlink oracle (bob CANNOT unlink alice's file; alice CAN)
	stickyDir := filepath.Join(labDir, "sticky")
	if err := os.Mkdir(stickyDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(stickyDir, 0o1777); err != nil {
		t.Fatal(err)
	}
	aliceFile := filepath.Join(stickyDir, "owned-by-alice")
	if err := os.WriteFile(aliceFile, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(aliceFile, uidAlice, gidAlice); err != nil {
		t.Fatal(err)
	}

	dirMeta, dirAncs := statMeta(stickyDir)
	bobUnlinkModel := CanUnlinkInDir(bob, dirMeta, uidAlice, dirAncs)
	bobUnlinkKernel := asFSUser(uidBob, gidBob, func() error { return syscall.Unlink(aliceFile) }) == nil
	if (bobUnlinkModel.Outcome == OutcomeAllow) != bobUnlinkKernel {
		t.Fatalf("sticky unlink bob discrepancy: modeled=%s kernel=%t", bobUnlinkModel.Outcome, bobUnlinkKernel)
	}

	aliceUnlinkModel := CanUnlinkInDir(alice, dirMeta, uidAlice, dirAncs)
	aliceUnlinkKernel := asFSUser(uidAlice, gidAlice, func() error { return syscall.Unlink(aliceFile) }) == nil
	if (aliceUnlinkModel.Outcome == OutcomeAllow) != aliceUnlinkKernel {
		t.Fatalf("sticky unlink alice discrepancy: modeled=%s kernel=%t", aliceUnlinkModel.Outcome, aliceUnlinkKernel)
	}

	// Case 6: Non-sticky writable directory replacement of root-owned 0600 file!
	openDir := filepath.Join(labDir, "open-dir")
	if err := os.Mkdir(openDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(openDir, 0o777); err != nil {
		t.Fatal(err)
	}
	rootOwned := filepath.Join(openDir, "root-config")
	if err := os.WriteFile(rootOwned, []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	openMeta, openAncs := statMeta(openDir)
	rootFileMeta, rootFileAncs := statMeta(rootOwned)

	// Model: content write DENIED, directory replacement ALLOWED
	writeDec := CanWrite(alice, rootFileMeta, rootFileAncs)
	writeKernel := kernelCanOpen(uidAlice, gidAlice, rootOwned, unix.O_WRONLY)
	if (writeDec.Outcome == OutcomeAllow) != writeKernel {
		t.Fatalf("content write discrepancy: modeled=%s kernel=%t", writeDec.Outcome, writeKernel)
	}
	replaceDec := CanReplaceEntry(alice, openMeta, rootFileMeta, openAncs)
	replaceKernel := asFSUser(uidAlice, gidAlice, func() error {
		if err := syscall.Unlink(rootOwned); err != nil {
			return err
		}
		fd, err := unix.Open(rootOwned, unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		return unix.Close(fd)
	}) == nil
	if (replaceDec.Outcome == OutcomeAllow) != replaceKernel {
		t.Fatalf("directory replacement discrepancy: modeled=%s kernel=%t", replaceDec.Outcome, replaceKernel)
	}

	// Case 7: FSGID != EGID kernel oracle (process EGID=0, thread FSGID=gidBob on root:gidAlice 0660 file -> kernel DENIES!)
	fsgidSubject := Subject{
		RealUID: 0, EffectiveUID: 0, FSUID: uidBob, HasFSUID: true,
		RealGID: 0, EffectiveGID: gidAlice, FSGID: gidBob, HasFSGID: true,
	}
	f3Meta, f3Ancs := statMeta(f3) // owned by root:gidAlice mode 0660
	fsgidModel := CanRead(fsgidSubject, f3Meta, f3Ancs)
	fsgidKernel := kernelCanOpen(uidBob, gidBob, f3, unix.O_RDONLY)
	if (fsgidModel.Outcome == OutcomeAllow) != fsgidKernel {
		t.Fatalf("FSGID != EGID oracle discrepancy: modeled=%s kernel=%t", fsgidModel.Outcome, fsgidKernel)
	}

	// Case 8: Directory with write but NO search bit (0766) -> kernel DENIES create
	noSearchDir := filepath.Join(labDir, "no-search")
	if err := os.Mkdir(noSearchDir, 0o766); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(noSearchDir, 0o766)
	nsMeta, nsAncs := statMeta(noSearchDir)
	createModel := CanCreateInDir(alice, nsMeta, nsAncs)
	createKernel := asFSUser(uidAlice, gidAlice, func() error {
		fd, err := unix.Open(filepath.Join(noSearchDir, "probe"), unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		return unix.Close(fd)
	}) == nil
	if (createModel.Outcome == OutcomeAllow) != createKernel {
		t.Fatalf("no-search dir create discrepancy: modeled=%s kernel=%t", createModel.Outcome, createKernel)
	}
}
