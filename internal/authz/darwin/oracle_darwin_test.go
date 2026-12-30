//go:build darwin

package darwin

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func livePrincipal(t *testing.T) Principal {
	t.Helper()
	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("os.Getgroups: %v", err)
	}
	supp := make([]uint32, 0, len(groups))
	for _, g := range groups {
		if g >= 0 {
			supp = append(supp, uint32(g))
		}
	}
	return Principal{
		UID:               uid,
		GID:               gid,
		SupplementaryGIDs: supp,
		GroupUUIDs:        []string{EveryoneUUID},
	}
}

func statMeta(t *testing.T, p string) FileMeta {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatalf("unix.Lstat(%s): %v", p, err)
	}
	var sfs unix.Statfs_t
	if err := unix.Statfs(p, &sfs); err != nil {
		t.Fatalf("unix.Statfs(%s): %v", p, err)
	}
	return FileMeta{
		Path:       p,
		Device:     uint64(st.Dev),
		Inode:      st.Ino,
		Mode:       uint32(st.Mode),
		UID:        st.Uid,
		GID:        st.Gid,
		IsDir:      (st.Mode & unix.S_IFMT) == unix.S_IFDIR,
		BSDFlags:   st.Flags,
		MountFlags: sfs.Flags,
		ACLKnown:   true,
	}
}

func TestOracleLivePOSIXModes(t *testing.T) {
	p := livePrincipal(t)
	tmp := t.TempDir()

	modes := []os.FileMode{0o600, 0o644, 0o444, 0o755, 0o666, 0o000}
	for _, mode := range modes {
		fpath := filepath.Join(tmp, mode.String())
		if err := os.WriteFile(fpath, []byte("lasa-oracle"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.Chmod(fpath, mode); err != nil {
			t.Fatalf("Chmod(%o): %v", mode, err)
		}
		t.Cleanup(func() { _ = os.Chmod(fpath, 0o600) })

		meta := statMeta(t, fpath)

		// Compare Read
		kernelRead := unix.Access(fpath, unix.R_OK) == nil
		modelRead := Evaluate(p, meta, OpRead)
		if (modelRead.Outcome == Allow) != kernelRead {
			t.Errorf("mode %04o OpRead mismatch: kernel=%v model=%+v", mode, kernelRead, modelRead)
		}

		// Compare Write
		kernelWrite := unix.Access(fpath, unix.W_OK) == nil
		modelWrite := Evaluate(p, meta, OpWrite)
		if (modelWrite.Outcome == Allow) != kernelWrite {
			t.Errorf("mode %04o OpWrite mismatch: kernel=%v model=%+v", mode, kernelWrite, modelWrite)
		}

		// Compare Execute
		kernelExec := unix.Access(fpath, unix.X_OK) == nil
		modelExec := Evaluate(p, meta, OpExecute)
		if (modelExec.Outcome == Allow) != kernelExec {
			t.Errorf("mode %04o OpExecute mismatch: kernel=%v model=%+v", mode, kernelExec, modelExec)
		}

		// Also cross-check real open(O_WRONLY) vs model Write.
		f, openErr := os.OpenFile(fpath, os.O_WRONLY, 0)
		if f != nil {
			_ = f.Close()
		}
		if (modelWrite.Outcome == Allow) != (openErr == nil) {
			t.Errorf("mode %04o open(O_WRONLY) mismatch: openErr=%v model=%+v", mode, openErr, modelWrite)
		}
	}
}

func TestOracleLiveUFImmutableAndAppend(t *testing.T) {
	p := livePrincipal(t)
	tmp := t.TempDir()

	// 1. Live UF_IMMUTABLE oracle test
	immPath := filepath.Join(tmp, "immutable.txt")
	if err := os.WriteFile(immPath, []byte("sealed"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := unix.Chflags(immPath, unix.UF_IMMUTABLE); err != nil {
		t.Fatalf("unix.Chflags(UF_IMMUTABLE): %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Chflags(immPath, 0)
	})

	immMeta := statMeta(t, immPath)
	if (immMeta.BSDFlags & FlagUFImmutable) == 0 {
		t.Fatalf("expected UF_IMMUTABLE in st.Flags, got %#x", immMeta.BSDFlags)
	}

	// Real XNU kernel MUST deny opening UF_IMMUTABLE file for writing
	if f, err := os.OpenFile(immPath, os.O_WRONLY, 0); err == nil {
		_ = f.Close()
		t.Fatal("expected kernel to deny O_WRONLY on UF_IMMUTABLE file")
	}
	// Real XNU kernel MUST allow reading UF_IMMUTABLE file
	if data, err := os.ReadFile(immPath); err != nil || string(data) != "sealed" {
		t.Fatalf("expected kernel read on UF_IMMUTABLE to succeed, got data=%q err=%v", string(data), err)
	}

	// Model MUST match kernel for both Write (Deny + ImmutableBlocked) and Read (Allow)
	dWrite := Evaluate(p, immMeta, OpWrite)
	if dWrite.Outcome != Deny || !dWrite.ImmutableBlocked {
		t.Fatalf("expected model Deny+ImmutableBlocked on UF_IMMUTABLE, got %+v", dWrite)
	}
	dRead := Evaluate(p, immMeta, OpRead)
	if dRead.Outcome != Allow {
		t.Fatalf("expected model Allow for Read on UF_IMMUTABLE, got %+v", dRead)
	}

	// 2. Live UF_APPEND oracle test
	appPath := filepath.Join(tmp, "append.txt")
	if err := os.WriteFile(appPath, []byte("line1\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := unix.Chflags(appPath, unix.UF_APPEND); err != nil {
		t.Fatalf("unix.Chflags(UF_APPEND): %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Chflags(appPath, 0)
	})

	appMeta := statMeta(t, appPath)
	if (appMeta.BSDFlags & FlagUFAppend) == 0 {
		t.Fatalf("expected UF_APPEND in st.Flags, got %#x", appMeta.BSDFlags)
	}

	// Real kernel denies truncating write, allows append!
	if f, err := os.OpenFile(appPath, os.O_WRONLY|os.O_TRUNC, 0); err == nil {
		_ = f.Close()
		t.Fatal("expected kernel to deny O_WRONLY|O_TRUNC on UF_APPEND file")
	}
	f, err := os.OpenFile(appPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("expected kernel to allow O_WRONLY|O_APPEND on UF_APPEND file: %v", err)
	}
	_, _ = f.WriteString("line2\n")
	_ = f.Close()

	if d := Evaluate(p, appMeta, OpWrite); d.Outcome != Deny || !d.ImmutableBlocked {
		t.Fatalf("expected model Deny+ImmutableBlocked for OpWrite on UF_APPEND, got %+v", d)
	}
	if d := Evaluate(p, appMeta, OpAppend); d.Outcome != Allow {
		t.Fatalf("expected model Allow for OpAppend on UF_APPEND, got %+v", d)
	}
}

func TestOracleLiveStickyDirAndStatfsMounts(t *testing.T) {
	p := livePrincipal(t)
	tmp := t.TempDir()

	// Create a real sticky directory (01777) and verify mode bit + model evaluation.
	sticky := filepath.Join(tmp, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatalf("Chmod sticky: %v", err)
	}

	stickyMeta := statMeta(t, sticky)
	if (stickyMeta.Mode & 0o1000) == 0 {
		t.Fatalf("expected sticky bit 01000 in st.Mode, got %o", stickyMeta.Mode)
	}
	// Owner of sticky dir can delete child.
	if d := Evaluate(p, stickyMeta, OpDeleteChild); d.Outcome != Allow {
		t.Fatalf("owner of sticky dir should be allowed delete_child, got %+v", d)
	}
	// Different unprivileged user cannot delete owner's child in sticky dir.
	otherUser := UnprivilegedUser(p.UID+1000, StaffGID)
	ownerUID := p.UID
	stickyMeta.DeleteTargetUID = &ownerUID
	if d := Evaluate(otherUser, stickyMeta, OpDeleteChild); d.Outcome != Deny || d.BlockedBy != "sticky_bit" {
		t.Fatalf("other user deleting owner's child in sticky dir should Deny, got %+v", d)
	}

	// Verify live Statfs mount flags on / (sealed read-only APFS root on modern macOS) and /tmp.
	rootMeta := statMeta(t, "/")
	if (rootMeta.MountFlags & MntReadOnly) != 0 {
		if d := Evaluate(Principal{UID: 0, GID: 0}, rootMeta, OpWrite); d.Outcome != Deny || d.BlockedBy != "mount_rdonly" {
			t.Fatalf("read-only root mount should Deny write, got %+v", d)
		}
	}
	if (stickyMeta.MountFlags & MntReadOnly) != 0 {
		t.Fatalf("expected temp dir mount to be writable, flags=%#x", stickyMeta.MountFlags)
	}
}

func TestOracleLiveDirectoryPermissions(t *testing.T) {
	p := livePrincipal(t)
	tmp := t.TempDir()

	// Compare real XNU directory read/write enforcement on 0500 (read+search only)
	// vs 0700 (read+write+search) against LASA's authorization model.
	roDir := filepath.Join(tmp, "ro-dir")
	if err := os.Mkdir(roDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatalf("Chmod 0500: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

	roMeta := statMeta(t, roDir)
	_, readDirErr := os.ReadDir(roDir)
	createErr := os.WriteFile(filepath.Join(roDir, "probe"), []byte("x"), 0o600)

	if d := Evaluate(p, roMeta, OpRead); (d.Outcome == Allow) != (readDirErr == nil) {
		t.Errorf("0500 dir OpRead mismatch: readDirErr=%v model=%+v", readDirErr, d)
	}
	if d := Evaluate(p, roMeta, OpWrite); (d.Outcome == Allow) != (createErr == nil) {
		t.Errorf("0500 dir OpWrite mismatch: createErr=%v model=%+v", createErr, d)
	}

	rwDir := filepath.Join(tmp, "rw-dir")
	if err := os.Mkdir(rwDir, 0o700); err != nil {
		t.Fatalf("Mkdir rw: %v", err)
	}
	rwMeta := statMeta(t, rwDir)
	rwCreateErr := os.WriteFile(filepath.Join(rwDir, "probe"), []byte("x"), 0o600)
	if d := Evaluate(p, rwMeta, OpWrite); (d.Outcome == Allow) != (rwCreateErr == nil) {
		t.Errorf("0700 dir OpWrite mismatch: createErr=%v model=%+v", rwCreateErr, d)
	}
}

func TestOracleLiveExtendedACL(t *testing.T) {
	p := livePrincipal(t)
	tmp := t.TempDir()
	f := filepath.Join(tmp, "acl-deny.txt")
	if err := os.WriteFile(f, []byte("secret"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// Apply a real macOS extended ACL denying write to the current UID.
	rule := fmt.Sprintf("user:#%d deny write", p.UID)
	if out, err := exec.Command("/bin/chmod", "+a", rule, f).CombinedOutput(); err != nil {
		t.Skipf("extended ACL unsupported on temp filesystem: %v (%s)", err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("/bin/chmod", "-a", rule, f).Run()
	})

	// Verify kernel actually enforces the extended ACL deny on open(O_WRONLY).
	var kernelDenied bool
	if fh, err := os.OpenFile(f, os.O_WRONLY, 0); err != nil {
		kernelDenied = true
	} else {
		_ = fh.Close()
	}

	// Verify model matches live kernel deny when supplied the matching deny ACE.
	meta := statMeta(t, f)
	uid := p.UID
	meta.ACL = []ACE{{PrincipalUID: &uid, Allow: false, Perms: []AccessOp{OpWrite}}}
	meta.ACLKnown = true
	d := Evaluate(p, meta, OpWrite)
	if (d.Outcome == Deny) != kernelDenied {
		t.Fatalf("extended ACL OpWrite mismatch: kernelDenied=%v model=%+v", kernelDenied, d)
	}
}
