//go:build linux

package integrity

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"github.com/jasonachkar/lasa/internal/platform/rpmdb"
)

type mockReader struct {
	files     map[string][]byte
	links     map[string]string
	dirs      map[string][]string
	readErrs  map[string]error
	namesErrs map[string]error
	linkErrs  map[string]error
}

func (m mockReader) Read(p string) ([]byte, error) {
	if err, ok := m.readErrs[p]; ok {
		return nil, err
	}
	if b, ok := m.files[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (m mockReader) Readlink(p string) (string, error) {
	if err, ok := m.linkErrs[p]; ok {
		return "", err
	}
	if l, ok := m.links[p]; ok {
		return l, nil
	}
	return "", os.ErrNotExist
}

func (m mockReader) Names(p string, _ int) ([]string, bool, error) {
	if err, ok := m.namesErrs[p]; ok {
		return nil, false, err
	}
	if d, ok := m.dirs[p]; ok {
		return d, false, nil
	}
	return nil, false, os.ErrNotExist
}

type fakeFileInfo struct {
	name  string
	size  int64
	mtime time.Time
	sys   any
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return f.mtime }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return f.sys }

func TestLinuxFileVerifierRealRootUsrMergeSymlinksAndBudgets(t *testing.T) {
	root := t.TempDir()
	// Set up usrmerge /bin -> usr/bin and a real file at /usr/bin/sudo
	if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(root, "bin")); err != nil {
		t.Fatal(err)
	}
	// Non-usrmerge /sbin -> opt/sbin
	if err := os.Symlink("opt/sbin", filepath.Join(root, "sbin")); err != nil {
		t.Fatal(err)
	}
	payload := []byte("trusted-binary-payload")
	sudoPath := filepath.Join(root, "usr", "bin", "sudo")
	if err := os.WriteFile(sudoPath, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	// Real symlink inside /usr/bin
	linkPath := filepath.Join(root, "usr", "bin", "sh")
	if err := os.Symlink("dash", linkPath); err != nil {
		t.Fatal(err)
	}

	s256 := sha256.Sum256(payload)
	s512 := sha512.Sum512(payload)
	s1 := sha1.Sum(payload)
	m5 := md5.Sum(payload)

	v := LinuxFileVerifier{RootPath: root}
	ctx := context.Background()

	// 1. All 4 hash algorithms + usrmerge resolution (/bin/sudo -> usr/bin/sudo)
	for _, tc := range []struct {
		path, alg, dig string
	}{
		{"/bin/sudo", "sha256", hex.EncodeToString(s256[:])},
		{"/usr/bin/sudo", "sha512", hex.EncodeToString(s512[:])},
		{"/usr/bin/sudo", "sha1", hex.EncodeToString(s1[:])},
		{"/usr/bin/sudo", "md5", hex.EncodeToString(m5[:])},
	} {
		out := v.Verify(ctx, FileExpectation{Path: tc.path, Algorithm: tc.alg, DigestHex: tc.dig}, newBudget(10))
		if out.Status != "match" {
			t.Fatalf("expected match for %s (%s), got %+v", tc.path, tc.alg, out)
		}
	}

	// Non-usrmerge symlink stays unresolved
	if got := resolveUsrMergeRel(root, "sbin/foo"); got != "sbin/foo" {
		t.Fatalf("expected non-usrmerge sbin/foo unchanged, got %q", got)
	}
	if got := resolveUsrMergeRel(root, "lib/foo"); got != "lib/foo" {
		t.Fatalf("expected missing lib symlink unchanged, got %q", got)
	}

	// 2. Digest mismatch, perm mismatch (mode & UID), missing file, symlink as regular file
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "sha256", DigestHex: strings.Repeat("0", 64)}, newBudget(10)); out.Status != "mismatch" {
		t.Fatalf("expected mismatch, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{
		Path: "/usr/bin/sudo", Algorithm: "sha256", DigestHex: hex.EncodeToString(s256[:]),
		CheckMode: true, ModePerm: 0o600,
	}, newBudget(10)); out.Status != "perm_mismatch" {
		t.Fatalf("expected mode perm_mismatch, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{
		Path: "/usr/bin/sudo", Algorithm: "sha256", DigestHex: hex.EncodeToString(s256[:]),
		CheckUID: true, UID: uint32(os.Geteuid() + 1),
	}, newBudget(10)); out.Status != "perm_mismatch" {
		t.Fatalf("expected uid perm_mismatch, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/nonexistent", Algorithm: "sha256", DigestHex: strings.Repeat("0", 64)}, newBudget(10)); out.Status != "missing" {
		t.Fatalf("expected missing, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sh", Algorithm: "sha256", DigestHex: strings.Repeat("0", 64)}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("expected unreadable for symlink regular-file check, got %+v", out)
	}

	// 3. Symlink verification via RootPath (match, mismatch, missing, unreadable on regular file)
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sh", Algorithm: "sha256", IsSymlink: true, LinkTarget: "dash"}, newBudget(10)); out.Status != "match" {
		t.Fatalf("expected symlink match, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sh", Algorithm: "sha256", IsSymlink: true, LinkTarget: "bash"}, newBudget(10)); out.Status != "mismatch" {
		t.Fatalf("expected symlink mismatch, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/nosuchlink", Algorithm: "sha256", IsSymlink: true, LinkTarget: "dash"}, newBudget(10)); out.Status != "missing" {
		t.Fatalf("expected symlink missing, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "sha256", IsSymlink: true, LinkTarget: "dash"}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("expected symlink unreadable on regular file, got %+v", out)
	}

	// 4. Budget limits (entry budget, per-file byte limit, total byte limit), cancelled ctx, unsupported alg, invalid path
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "sha256", DigestHex: hex.EncodeToString(s256[:])}, &HashBudget{MaxEntries: 1, EntriesUsed: 1}); out.Status != "budget" {
		t.Fatalf("expected entry budget exhaustion, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "sha256", DigestHex: hex.EncodeToString(s256[:])}, &HashBudget{MaxFileBytes: 4}); out.Status != "budget" {
		t.Fatalf("expected per-file byte budget exhaustion, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "sha256", DigestHex: hex.EncodeToString(s256[:])}, &HashBudget{MaxTotalBytes: 4}); out.Status != "budget" {
		t.Fatalf("expected total byte budget exhaustion, got %+v", out)
	}
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if out := v.Verify(cctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "sha256"}, newBudget(10)); out.Status != "cancelled" {
		t.Fatalf("expected cancelled, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/usr/bin/sudo", Algorithm: "blake99"}, newBudget(10)); out.Status != "unsupported_alg" {
		t.Fatalf("expected unsupported_alg, got %+v", out)
	}
	if out := v.Verify(ctx, FileExpectation{Path: "/", Algorithm: "sha256"}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("expected invalid root path unreadable, got %+v", out)
	}

	// 5. Fallback verifier (symlinks + regular files + errors + nil fallback)
	fb := LinuxFileVerifier{Fallback: mockReader{
		files:    map[string][]byte{"usr/bin/a": payload},
		links:    map[string]string{"usr/bin/l": "target"},
		readErrs: map[string]error{"usr/bin/err": errors.New("io err")},
		linkErrs: map[string]error{"usr/bin/lerr": errors.New("perm err")},
	}}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/l", Algorithm: "sha256", IsSymlink: true, LinkTarget: "target"}, newBudget(10)); out.Status != "match" {
		t.Fatalf("fallback symlink match failed: %+v", out)
	}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/l", Algorithm: "sha256", IsSymlink: true, LinkTarget: "wrong"}, newBudget(10)); out.Status != "mismatch" {
		t.Fatalf("fallback symlink mismatch failed: %+v", out)
	}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/lmiss", Algorithm: "sha256", IsSymlink: true, LinkTarget: "t"}, newBudget(10)); out.Status != "missing" {
		t.Fatalf("fallback symlink missing failed: %+v", out)
	}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/lerr", Algorithm: "sha256", IsSymlink: true, LinkTarget: "t"}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("fallback symlink err failed: %+v", out)
	}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/err", Algorithm: "sha256"}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("fallback read err failed: %+v", out)
	}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/a", Algorithm: "sha256"}, &HashBudget{MaxFileBytes: 2}); out.Status != "budget" {
		t.Fatalf("fallback per-file budget failed: %+v", out)
	}
	if out := fb.Verify(ctx, FileExpectation{Path: "/usr/bin/a", Algorithm: "sha256"}, &HashBudget{MaxTotalBytes: 2}); out.Status != "budget" {
		t.Fatalf("fallback total budget failed: %+v", out)
	}
	nilV := LinuxFileVerifier{}
	if out := nilV.Verify(ctx, FileExpectation{Path: "/usr/bin/a", Algorithm: "sha256", IsSymlink: true}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("nil fallback symlink failed: %+v", out)
	}
	if out := nilV.Verify(ctx, FileExpectation{Path: "/usr/bin/a", Algorithm: "sha256"}, newBudget(10)); out.Status != "unreadable" {
		t.Fatalf("nil fallback regular failed: %+v", out)
	}

	// 6. Helper edge cases: fileChangedDuringRead, expectedHexLen, isPrivilegedRelPath, applyOutcome
	t0 := time.Now()
	if !fileChangedDuringRead(fakeFileInfo{size: 10, mtime: t0}, fakeFileInfo{size: 11, mtime: t0}) {
		t.Fatal("expected size change detection")
	}
	if fileChangedDuringRead(fakeFileInfo{size: 10, mtime: t0}, fakeFileInfo{size: 10, mtime: t0}) {
		t.Fatal("expected unchanged file info to return false")
	}
	if expectedHexLen("sha512") != 128 || expectedHexLen("sha1") != 40 || expectedHexLen("md5") != 32 || expectedHexLen("bogus") != 0 {
		t.Fatal("unexpected expectedHexLen values")
	}
	if !isPrivilegedRelPath("lib64/ld-linux-x86-64.so.2") || !isPrivilegedRelPath("lib/ld-musl-x86_64.so.1") {
		t.Fatal("expected dynamic loader paths to be privileged")
	}
	if isPrivilegedRelPath("usr/bin/../etc/passwd") || isPrivilegedRelPath("usr/sbin/../../shadow") {
		t.Fatal("expected traversal path to be rejected by isPrivilegedRelPath")
	}
	var sum VerifySummary
	for _, st := range []string{"match", "mismatch", "missing", "unreadable", "changed", "perm_mismatch", "unsupported_alg", "budget", "cancelled"} {
		applyOutcome(&sum, verifyOutcome{Status: st, Detail: st})
	}
	if sum.Verified != 1 || len(sum.Mismatched) != 1 || len(sum.Missing) != 1 || len(sum.Unreadable) != 1 ||
		len(sum.MetadataChanged) != 1 || len(sum.PermMismatch) != 1 || len(sum.UnsupportedAlg) != 1 ||
		sum.SkippedBudget != 1 || sum.Error != "cancelled" {
		t.Fatalf("applyOutcome missed statuses: %+v", sum)
	}
}

func TestCustomBaselineAndCollectorEdgeCases(t *testing.T) {
	c := Collector{Root: mockReader{}, HostID: "h1"}
	if d := c.Descriptor(); d.ID != "integrity" || len(d.Features) == 0 {
		t.Fatalf("unexpected Descriptor: %+v", d)
	}
	if hasDir(nil, "a") || hasFile(nil, "a") {
		t.Fatal("nil reader helpers must return false")
	}

	// Cancelled Collect returns early with Inconclusive
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	cb := c.Collect(cctx)
	if cb.Coverage.Inconclusive == 0 {
		t.Fatal("expected inconclusive on cancelled Collect")
	}

	// Collect with permission denied on AIDE & IMA + valid IMA enabled
	permC := Collector{
		Root: mockReader{
			readErrs: map[string]error{
				"etc/aide/aide.conf": os.ErrPermission,
				"sys/kernel/security/ima/runtime_measurements_count": os.ErrPermission,
			},
		},
		HostID: "h1",
	}
	pb := permC.Collect(context.Background())
	if pb.Coverage.Inconclusive < 2 {
		t.Fatalf("expected >= 2 inconclusive checks on EACCES, got %+v", pb.Coverage)
	}

	imaC := Collector{
		Root: mockReader{
			files: map[string][]byte{
				"etc/aide.conf": []byte("# aide"),
				"sys/kernel/security/ima/runtime_measurements_count": []byte("42\n"),
			},
		},
		HostID: "h1",
	}
	ib := imaC.Collect(context.Background())
	foundIMA := false
	for _, o := range ib.Observations {
		if o.Key == "fim.ima_enabled" && o.Value == "1" {
			foundIMA = true
		}
	}
	if !foundIMA {
		t.Fatal("expected fim.ima_enabled=1")
	}

	// Custom baseline manifest error/security cases
	tmp := t.TempDir()
	// 1. Directory instead of regular file
	if sum := verifyCustomBaseline(context.Background(), tmp, LinuxFileVerifier{}, 10); sum.Error == "" {
		t.Fatal("expected error when manifest path is a directory")
	}
	// 2. Oversized manifest (readRegularBounded limit check)
	bigPath := filepath.Join(tmp, "big.json")
	_ = os.WriteFile(bigPath, bytes.Repeat([]byte(" "), 256), 0o600)
	if _, err := readRegularBounded(bigPath, 64); err == nil {
		t.Fatal("expected readRegularBounded to reject oversized file")
	}
	// 3. Various malformed / hostile manifests
	badManifests := []struct {
		name, body string
	}{
		{"non_object", `["not", "an", "object"]`},
		{"files_not_object", `{"files": ["a"]}`},
		{"duplicate_key", `{"files": {"/usr/bin/a": "11", "/usr/bin/a": "22"}}`},
		{"unknown_field", `{"unknown": 1, "files": {}}`},
		{"bad_schema", `{"schema": "wrong/v2", "files": {}}`},
		{"weak_alg", `{"algorithm": "md5", "files": {"/usr/bin/a": "00000000000000000000000000000000"}}`},
		{"empty_files", `{"schema": "lasa.integrity-baseline/v1", "files": {}}`},
	}
	for _, tc := range badManifests {
		p := filepath.Join(tmp, tc.name+".json")
		_ = os.WriteFile(p, []byte(tc.body), 0o600)
		sum := verifyCustomBaseline(context.Background(), p, LinuxFileVerifier{}, 10)
		if sum.Error == "" {
			t.Errorf("manifest %s unexpectedly succeeded: %+v", tc.name, sum)
		}
	}

	// 4. Valid sha512 manifest mixed with invalid entries (relative path, bad len, bad hex)
	s512 := sha512.Sum512([]byte("ok"))
	mixedPath := filepath.Join(tmp, "mixed.json")
	mixedBody := `{"schema":"lasa.integrity-baseline/v1","algorithm":"sha512","files":{` +
		`"relative/bin":"` + hex.EncodeToString(s512[:]) + `",` +
		`"/usr/bin/short":"abcd",` +
		`"/usr/bin/badhex":"` + strings.Repeat("z", 128) + `",` +
		`"/usr/bin/good":"` + hex.EncodeToString(s512[:]) + `"}}`
	_ = os.WriteFile(mixedPath, []byte(mixedBody), 0o600)
	v := LinuxFileVerifier{Fallback: mockReader{files: map[string][]byte{"usr/bin/good": []byte("ok")}}}
	sum := verifyCustomBaseline(context.Background(), mixedPath, v, 10)
	if sum.Verified != 1 || len(sum.InvalidEntries) != 3 || sum.Complete {
		t.Fatalf("unexpected mixed sha512 baseline summary: %+v", sum)
	}

	// emitVerifySummary partial reasons (MetadataChanged, InvalidEntries, Unreadable, Error)
	for _, s := range []VerifySummary{
		{Provider: "p", Verified: 1, MetadataChanged: []string{"/a"}},
		{Provider: "p", Verified: 1, InvalidEntries: []string{"/a"}},
		{Provider: "p", Verified: 1, Unreadable: []string{"/a"}},
		{Provider: "p", Verified: 1, Error: "cancelled"},
		{Provider: "p", Verified: 1, Missing: []string{"/a"}, Mismatched: []string{"/b"}, SkippedBudget: 2},
	} {
		var b domain.Batch
		emitVerifySummary("pkg", s,
			func(string, string, string, domain.State) {},
			func(string, string, string, string) {},
			&b,
		)
		if len(b.Diagnostics) == 0 {
			t.Errorf("expected diagnostic for incomplete summary %+v", s)
		}
	}
}

func TestDPKGAPKPacmanAndRPMProviderEdgeCases(t *testing.T) {
	ctx := context.Background()
	content := []byte("bin-content")
	m5 := md5.Sum(content)
	s1 := sha1.Sum(content)
	s256 := sha256.Sum256(content)
	s512 := sha512.Sum512(content)

	// --- DPKG edge cases ---
	// 1. Permission denied listing dpkg/info
	if sum := verifyDPKG(ctx, mockReader{namesErrs: map[string]error{"var/lib/dpkg/info": os.ErrPermission}}, LinuxFileVerifier{}, 10); !strings.Contains(sum.Error, "permission denied") {
		t.Fatalf("expected dpkg permission denied, got %+v", sum)
	}
	// 2. Fallback direct probe when Names returns ErrNotExist + invalid hex / bad len / unreadable / duplicate
	dpkgR := mockReader{
		files: map[string][]byte{
			"var/lib/dpkg/info/sudo:amd64.md5sums": []byte(
				"\nshortline\n" +
					hex.EncodeToString(m5[:]) + " usr/bin/sudo\n" +
					hex.EncodeToString(m5[:]) + " usr/bin/sudo\n" + // duplicate
					hex.EncodeToString(m5[:]) + "  usr/bin/sudo helper\n" + // path with space
					hex.EncodeToString(m5[:]) + "  usr/bin/../etc/passwd\n" + // traversal rejected
					"abcd usr/bin/badlen\n" +
					strings.Repeat("g", 32) + " usr/bin/badhex\n" +
					hex.EncodeToString(m5[:]) + " etc/nonpriv.conf\n",
			),
			"usr/bin/sudo":        content,
			"usr/bin/sudo helper": content,
		},
		readErrs: map[string]error{
			"var/lib/dpkg/info/passwd.md5sums": errors.New("read failed"),
		},
	}
	sumDPKG := verifyDPKG(ctx, dpkgR, LinuxFileVerifier{Fallback: dpkgR}, 10)
	if sumDPKG.Verified != 2 || len(sumDPKG.InvalidEntries) != 2 || len(sumDPKG.Unreadable) != 1 {
		t.Fatalf("unexpected dpkg edge summary: %+v", sumDPKG)
	}
	// 3. Cancelled context in dpkg
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if sum := verifyDPKG(cctx, dpkgR, LinuxFileVerifier{Fallback: dpkgR}, 10); sum.Error == "" {
		t.Fatal("expected dpkg cancellation error")
	}

	// --- APK edge cases ---
	if sum := verifyAPK(ctx, mockReader{readErrs: map[string]error{"lib/apk/db/installed": os.ErrPermission}}, LinuxFileVerifier{}, 10); !strings.Contains(sum.Error, "permission denied") {
		t.Fatalf("expected apk permission denied, got %+v", sum)
	}
	if sum := verifyAPK(ctx, mockReader{readErrs: map[string]error{"lib/apk/db/installed": errors.New("boom")}}, LinuxFileVerifier{}, 10); sum.Error != "boom" {
		t.Fatalf("expected apk generic error, got %+v", sum)
	}
	q1 := "Q1" + base64.StdEncoding.EncodeToString(s1[:])
	q2 := "Q2" + base64.StdEncoding.EncodeToString(s256[:])
	apkDB := strings.Join([]string{
		"garbage line",
		"P:sudo",
		"F:usr/bin",
		"R:sudo",
		"a:0:0:755",
		"Z:" + q2,
		"R:sudo", // duplicate
		"Z:" + q2,
		"R:badq1",
		"Z:Q1notbase64!!",
		"R:badq2",
		"Z:Q2AAAA",
		"R:badprefix",
		"Z:Q9AAAA",
		"",
		"P:unimportant",
		"F:usr/bin",
		"R:ignored",
		"Z:" + q1,
	}, "\n")
	apkR := mockReader{files: map[string][]byte{"lib/apk/db/installed": []byte(apkDB), "usr/bin/sudo": content}}
	sumAPK := verifyAPK(ctx, apkR, LinuxFileVerifier{Fallback: apkR}, 10)
	if sumAPK.Algorithm != "sha256" || sumAPK.Verified != 1 || len(sumAPK.InvalidEntries) != 3 {
		t.Fatalf("unexpected apk Q2 summary: %+v", sumAPK)
	}
	// Q1-only sets Algorithm="sha1"
	apkQ1 := "P:busybox\nF:bin\nR:busybox\nZ:" + q1 + "\n"
	apkR1 := mockReader{files: map[string][]byte{"lib/apk/db/installed": []byte(apkQ1), "bin/busybox": content}}
	sumAPK1 := verifyAPK(ctx, apkR1, LinuxFileVerifier{Fallback: apkR1}, 10)
	if sumAPK1.Algorithm != "sha1" || sumAPK1.Verified != 1 {
		t.Fatalf("unexpected apk Q1 summary: %+v", sumAPK1)
	}

	// --- Pacman edge cases ---
	if sum := verifyPacman(ctx, mockReader{namesErrs: map[string]error{"var/lib/pacman/local": errors.New("denied")}}, LinuxFileVerifier{}, 10); sum.Error == "" {
		t.Fatal("expected pacman Names error")
	}
	if pacmanDirToPkgName("nodash") != "nodash" || pacmanDirToPkgName("one-dash") != "one" || pacmanDirToPkgName("util-linux-2.40-1") != "util-linux" {
		t.Fatal("unexpected pacmanDirToPkgName results")
	}
	// Gzipped mtree + bad gzip + plain mtree limit
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(
		"#mtree\n" +
			"/set type=file mode=0755\n" +
			"/unset uid\n" +
			"./usr/bin/sudo sha256digest=" + hex.EncodeToString(s256[:]) + "\n" +
			"./usr/bin/sudo sha256digest=" + hex.EncodeToString(s256[:]) + "\n" + // dup
			"./usr/bin/sh type=link link=dash\n" +
			"./usr/bin/badlen sha256digest=abcd\n" +
			"./usr/bin/badhex sha256digest=" + strings.Repeat("z", 64) + "\n" +
			"./etc/nonpriv sha256digest=" + hex.EncodeToString(s256[:]) + "\n",
	))
	_ = gw.Close()
	pacR := mockReader{
		dirs: map[string][]string{
			"var/lib/pacman/local": {"sudo-1.9-1", "shadow-4.14-1", "openssl-3.2-1", "unrelated-1.0-1"},
		},
		files: map[string][]byte{
			"var/lib/pacman/local/sudo-1.9-1/mtree":    gzBuf.Bytes(),
			"var/lib/pacman/local/shadow-4.14-1/mtree": {0x1f, 0x8b, 0x00, 0x00}, // corrupt gzip
			"usr/bin/sudo": content,
		},
		links: map[string]string{"usr/bin/sh": "dash"},
		readErrs: map[string]error{
			"var/lib/pacman/local/openssl-3.2-1/mtree": errors.New("io error"),
		},
	}
	sumPac := verifyPacman(ctx, pacR, LinuxFileVerifier{Fallback: pacR}, 10)
	if sumPac.Verified != 2 || len(sumPac.Unreadable) != 1 || len(sumPac.InvalidEntries) != 3 {
		t.Fatalf("unexpected pacman edge summary: %+v", sumPac)
	}
	if _, err := gunzipBounded([]byte("too-big"), 2); err == nil {
		t.Fatal("expected plain gunzipBounded size limit error")
	}

	// --- RPM edge cases ---
	// Corrupt NDB Packages.db returns rpm-ndb parse error (never false PASS or unsupported skip).
	ndbRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(ndbRoot, "usr", "lib", "sysimage", "rpm"), 0o755)
	_ = os.WriteFile(filepath.Join(ndbRoot, "usr", "lib", "sysimage", "rpm", "Packages.db"), []byte("ndb"), 0o644)
	if res := verifyRPM(ctx, ndbRoot, nil, LinuxFileVerifier{}, 10); res.Provider != "rpm-ndb" || res.Error == "" || res.Complete {
		t.Fatalf("expected rpm-ndb parse error on corrupt Packages.db, got %+v", res)
	}
	bdbRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bdbRoot, "var", "lib", "rpm"), 0o755)
	_ = os.WriteFile(filepath.Join(bdbRoot, "var", "lib", "rpm", "Packages"), []byte("bdb"), 0o644)
	if b, _ := detectNonSQLiteRPMBackend(bdbRoot, nil); b != "rpm-bdb-unsupported" {
		t.Fatalf("expected rpm-bdb-unsupported, got %q", b)
	}
	if b, _ := detectNonSQLiteRPMBackend(t.TempDir(), nil); b != "rpm-unsupported-db" {
		t.Fatalf("expected rpm-unsupported-db, got %q", b)
	}
	if res := verifyRPM(ctx, "", mockReader{files: map[string][]byte{"var/lib/rpm/Packages.db": []byte("x")}}, LinuxFileVerifier{}, 10); res.Provider != "rpm-ndb" || res.Error == "" {
		t.Fatalf("expected reader rpm-ndb parse error, got %+v", res)
	}
	if b, _ := detectNonSQLiteRPMBackend("", mockReader{files: map[string][]byte{"usr/lib/sysimage/rpm/Packages": []byte("x")}}); b != "rpm-bdb-unsupported" {
		t.Fatalf("expected reader rpm-bdb-unsupported, got %q", b)
	}
	if b, _ := detectNonSQLiteRPMBackend("", nil); b != "rpm-unsupported-db" {
		t.Fatalf("expected nil reader rpm-unsupported-db, got %q", b)
	}

	// verifyRPM error paths: bad sqlite data & read error
	badRPM := verifyRPM(ctx, "", mockReader{files: map[string][]byte{"var/lib/rpm/rpmdb.sqlite": []byte("corrupt")}}, LinuxFileVerifier{}, 10)
	if badRPM.Error == "" {
		t.Fatal("expected error for corrupt rpmdb.sqlite")
	}
	errRPM := verifyRPM(ctx, "", mockReader{readErrs: map[string]error{"var/lib/rpm/rpmdb.sqlite": errors.New("denied")}}, LinuxFileVerifier{}, 10)
	if errRPM.Error == "" {
		t.Fatal("expected read error propagation in verifyRPM")
	}
	// NDB detected through Collector.Collect with real linux.FS
	cNDB := Collector{Root: linux.FS{Root: ndbRoot}, RootPath: ndbRoot, HostID: "h1"}
	nb := cNDB.Collect(ctx)
	if len(nb.Diagnostics) == 0 {
		t.Fatal("expected UNSUPPORTED_BACKEND diagnostic for RPM NDB")
	}

	// parseRPMHeaderEntries with magic header, SHA-512, SHA-1, MD5, unknown algo, config/ghost/non-regular/bad-dir/bad-hex
	buildRPM := func(pkg string, algo uint32, digests []string, flags []uint32, modes []uint16, dirIdxs []uint32) []byte {
		var store bytes.Buffer
		type idx struct{ tag, typ, off, cnt uint32 }
		var idxs []idx
		add := func(tag, typ uint32, b []byte, cnt uint32) {
			idxs = append(idxs, idx{tag, typ, uint32(store.Len()), cnt})
			store.Write(b)
		}
		add(rpmdb.TagName, rpmdb.TypeString, append([]byte(pkg), 0), 1)
		if algo != 0 {
			var ab [4]byte
			binary.BigEndian.PutUint32(ab[:], algo)
			add(rpmdb.TagFileDigestAlgo, rpmdb.TypeInt32, ab[:], 1)
		}
		add(rpmdb.TagDirNames, rpmdb.TypeStringArray, []byte("/usr/bin/\x00"), 1)
		var baseBuf, digBuf bytes.Buffer
		for i, d := range digests {
			baseBuf.WriteString("f" + string(rune('a'+i)))
			baseBuf.WriteByte(0)
			digBuf.WriteString(d)
			digBuf.WriteByte(0)
		}
		add(rpmdb.TagBaseNames, rpmdb.TypeStringArray, baseBuf.Bytes(), uint32(len(digests)))
		add(rpmdb.TagFileDigests, rpmdb.TypeStringArray, digBuf.Bytes(), uint32(len(digests)))
		var diBuf, flBuf, mdBuf bytes.Buffer
		for _, v := range dirIdxs {
			_ = binary.Write(&diBuf, binary.BigEndian, v)
		}
		add(rpmdb.TagDirIndexes, rpmdb.TypeInt32, diBuf.Bytes(), uint32(len(dirIdxs)))
		for _, v := range flags {
			_ = binary.Write(&flBuf, binary.BigEndian, v)
		}
		add(rpmdb.TagFileFlags, rpmdb.TypeInt32, flBuf.Bytes(), uint32(len(flags)))
		for _, v := range modes {
			_ = binary.Write(&mdBuf, binary.BigEndian, v)
		}
		add(rpmdb.TagFileModes, rpmdb.TypeInt16, mdBuf.Bytes(), uint32(len(modes)))

		var out bytes.Buffer
		out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
		_ = binary.Write(&out, binary.BigEndian, uint32(len(idxs)))
		_ = binary.Write(&out, binary.BigEndian, uint32(store.Len()))
		for _, ix := range idxs {
			_ = binary.Write(&out, binary.BigEndian, ix.tag)
			_ = binary.Write(&out, binary.BigEndian, ix.typ)
			_ = binary.Write(&out, binary.BigEndian, ix.off)
			_ = binary.Write(&out, binary.BigEndian, ix.cnt)
		}
		out.Write(store.Bytes())
		return out.Bytes()
	}

	// Short / corrupt RPM blobs return nil
	if exps, _ := parseRPMHeaderEntries([]byte{1, 2}, map[string]bool{}); len(exps) != 0 {
		t.Fatal("expected nil for short blob")
	}
	if exps, _ := parseRPMHeaderEntries(make([]byte, 20), map[string]bool{}); len(exps) != 0 {
		t.Fatal("expected nil for zero nindex blob")
	}
	overflowHdr := make([]byte, 24)
	binary.BigEndian.PutUint32(overflowHdr[0:4], 1)
	binary.BigEndian.PutUint32(overflowHdr[4:8], 0xffffffff)
	if exps, _ := parseRPMHeaderEntries(overflowHdr, map[string]bool{}); len(exps) != 0 {
		t.Fatal("expected nil for overflowing hsize blob")
	}
	// SHA-512 with config skip, non-regular skip, OOB dirIdx skip, empty digest skip, bad len, bad hex, valid entry
	b512 := buildRPM("sudo", rpmHashSHA512,
		[]string{
			hex.EncodeToString(s512[:]), // config -> skipped
			hex.EncodeToString(s512[:]), // symlink mode -> skipped
			hex.EncodeToString(s512[:]), // OOB dirIdx -> skipped
			"",                          // empty -> skipped
			"abcd",                      // invalid len
			strings.Repeat("z", 128),    // invalid hex
			hex.EncodeToString(s512[:]), // valid!
		},
		[]uint32{rpmFileConfig, 0, 0, 0, 0, 0, 0},
		[]uint16{0o100755, 0o120777, 0o100755, 0o100755, 0o100755, 0o100755, 0o100755},
		[]uint32{0, 0, 99, 0, 0, 0, 0},
	)
	exps, inv := parseRPMHeaderEntries(b512, map[string]bool{})
	if len(exps) != 1 || exps[0].Algorithm != "sha512" || len(inv) != 2 {
		t.Fatalf("unexpected SHA-512 RPM parse: exps=%+v inv=%+v", exps, inv)
	}
	// SHA-1, default MD5, and unknown algorithm
	b1 := buildRPM("sudo", rpmHashSHA1, []string{hex.EncodeToString(s1[:])}, []uint32{0}, []uint16{0o100755}, []uint32{0})
	if e, _ := parseRPMHeaderEntries(b1, map[string]bool{}); len(e) != 1 || e[0].Algorithm != "sha1" {
		t.Fatalf("unexpected SHA-1 RPM parse: %+v", e)
	}
	bMD5 := buildRPM("sudo", 0, []string{hex.EncodeToString(m5[:])}, []uint32{0}, []uint16{0o100755}, []uint32{0})
	if e, _ := parseRPMHeaderEntries(bMD5, map[string]bool{}); len(e) != 1 || e[0].Algorithm != "md5" {
		t.Fatalf("unexpected MD5 RPM parse: %+v", e)
	}
	bUnk := buildRPM("sudo", 99, []string{"deadbeef"}, []uint32{0}, []uint16{0o100755}, []uint32{0})
	if e, _ := parseRPMHeaderEntries(bUnk, map[string]bool{}); len(e) != 1 || e[0].Algorithm != "rpm-algo-99" {
		t.Fatalf("unexpected unknown-algo RPM parse: %+v", e)
	}
}
