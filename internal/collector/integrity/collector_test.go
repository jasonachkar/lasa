//go:build linux

package integrity

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/platform/rpmdb"
)

type memReader struct {
	files  map[string][]byte
	dirs   map[string][]string
	links  map[string]string
	denied map[string]bool
}

func (m memReader) Read(p string) ([]byte, error) {
	if m.denied != nil && m.denied[p] {
		return nil, os.ErrPermission
	}
	if v, ok := m.files[p]; ok {
		return v, nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(p string) (string, error) {
	if v, ok := m.links[p]; ok {
		return v, nil
	}
	return "", fs.ErrNotExist
}
func (m memReader) Names(p string, limit int) ([]string, bool, error) {
	if m.denied != nil && m.denied[p] {
		return nil, false, os.ErrPermission
	}
	if d, ok := m.dirs[p]; ok {
		if limit > 0 && len(d) > limit {
			return d[:limit], true, nil
		}
		return d, false, nil
	}
	return nil, false, fs.ErrNotExist
}

func obsMap(b domain.Batch) map[string]domain.Observation {
	m := make(map[string]domain.Observation, len(b.Observations))
	for _, o := range b.Observations {
		m[o.Key] = o
	}
	return m
}

func TestIntegrityCollectorDpkgAndCustomBaseline(t *testing.T) {
	goodBin := []byte("clean-sudo-binary")
	badBin := []byte("tampered-passwd-binary")
	goodMD5 := md5.Sum(goodBin)
	wrongMD5 := md5.Sum([]byte("original-passwd-binary"))

	root := memReader{
		files: map[string][]byte{
			"etc/aide/aide.conf":               []byte("database=file:/var/lib/aide/aide.db\n"),
			"var/lib/dpkg/info/sudo.md5sums":   []byte(hex.EncodeToString(goodMD5[:]) + "  usr/bin/sudo\n"),
			"var/lib/dpkg/info/passwd.md5sums": []byte(hex.EncodeToString(wrongMD5[:]) + "  usr/bin/passwd\n"),
			"usr/bin/sudo":                     goodBin,
			"usr/bin/passwd":                   badBin,
		},
		dirs: map[string][]string{
			"var/lib/dpkg/info": {"sudo.md5sums", "passwd.md5sums"},
		},
	}

	goodSHA := sha256.Sum256(goodBin)
	bfPath := filepath.Join(t.TempDir(), "baseline.json")
	rawBF, _ := json.Marshal(BaselineFile{Files: map[string]string{
		"/usr/bin/sudo":   hex.EncodeToString(goodSHA[:]),
		"/usr/bin/passwd": "0000000000000000000000000000000000000000000000000000000000000000",
	}})
	if err := os.WriteFile(bfPath, rawBF, 0o600); err != nil {
		t.Fatal(err)
	}

	b := (Collector{Root: root, BinaryRoot: root, BaselinePath: bfPath, HostID: "h1"}).Collect(context.Background())
	obs := obsMap(b)
	if obs["fim.aide_configured"].Value != "1" {
		t.Fatalf("expected aide_configured=1, got %+v", obs["fim.aide_configured"])
	}
	if obs["fim.pkg_verified_count"].Value != "2" || obs["fim.pkg_mismatch_count"].Value != "1" {
		t.Fatalf("expected 2 verified / 1 mismatch dpkg binaries, got %+v %+v", obs["fim.pkg_verified_count"], obs["fim.pkg_mismatch_count"])
	}
	if obs["fim.baseline_mismatch_count"].Value != "1" {
		t.Fatalf("expected 1 baseline mismatch, got %+v", obs["fim.baseline_mismatch_count"])
	}
}

func TestIntegrityUnreadableAndBudgetExhaustionMarkIncomplete(t *testing.T) {
	goodBin := []byte("clean-sudo-binary")
	goodMD5 := md5.Sum(goodBin)
	b2 := []byte("clean-su-binary")
	md5b2 := md5.Sum(b2)

	// Case 1: Unreadable binary MUST mark complete=false (never silent pass!)
	rootDenied := memReader{
		files: map[string][]byte{
			"var/lib/dpkg/info/sudo.md5sums": []byte(hex.EncodeToString(goodMD5[:]) + "  usr/bin/sudo\n" + hex.EncodeToString(md5b2[:]) + "  usr/bin/su\n"),
			"usr/bin/sudo":                   goodBin,
		},
		dirs:   map[string][]string{"var/lib/dpkg/info": {"sudo.md5sums"}},
		denied: map[string]bool{"usr/bin/su": true},
	}
	res1 := (Collector{Root: rootDenied, BinaryRoot: rootDenied, HostID: "h1"}).Collect(context.Background())
	o1 := obsMap(res1)
	if o1["fim.pkg_complete"].Value != "false" || o1["fim.pkg_unreadable_count"].Value != "1" {
		t.Fatalf("expected complete=false and unreadable=1, got complete=%+v unreadable=%+v", o1["fim.pkg_complete"], o1["fim.pkg_unreadable_count"])
	}

	// Case 2: Global entry budget exhaustion MUST mark complete=false & skipped_budget_count > 0!
	rootCap := memReader{
		files: map[string][]byte{
			"var/lib/dpkg/info/sudo.md5sums": []byte(hex.EncodeToString(goodMD5[:]) + "  usr/bin/sudo\n" + hex.EncodeToString(md5b2[:]) + "  usr/bin/su\n"),
			"usr/bin/sudo":                   goodBin,
			"usr/bin/su":                     b2,
		},
		dirs: map[string][]string{"var/lib/dpkg/info": {"sudo.md5sums"}},
	}
	res2 := (Collector{Root: rootCap, BinaryRoot: rootCap, MaxPkgEntries: 1, HostID: "h1"}).Collect(context.Background())
	o2 := obsMap(res2)
	if o2["fim.pkg_complete"].Value != "false" || o2["fim.pkg_skipped_budget_count"].Value != "1" {
		t.Fatalf("expected complete=false and skipped_budget_count=1, got complete=%+v skipped=%+v", o2["fim.pkg_complete"], o2["fim.pkg_skipped_budget_count"])
	}
}

func TestIntegrityProviderAPK(t *testing.T) {
	good := []byte("alpine-busybox-bin")
	bad := []byte("alpine-tampered-sshd")
	h1 := sha1.Sum(good)
	h2 := sha256.Sum256([]byte("alpine-original-sshd"))
	q1 := "Q1" + base64.StdEncoding.EncodeToString(h1[:])
	q2 := "Q2" + base64.StdEncoding.EncodeToString(h2[:])

	apkDB := strings.Join([]string{
		"P:busybox",
		"V:1.36.1-r29",
		"F:bin",
		"R:busybox",
		"Z:" + q1,
		"",
		"P:openssh-server",
		"V:9.7_p1-r4",
		"F:usr/sbin",
		"R:sshd",
		"Z:" + q2,
		"",
	}, "\n")
	root := memReader{
		files: map[string][]byte{
			"lib/apk/db/installed": []byte(apkDB),
			"bin/busybox":          good,
			"usr/sbin/sshd":        bad,
		},
	}
	res := (Collector{Root: root, BinaryRoot: root, HostID: "h1"}).Collect(context.Background())
	obs := obsMap(res)
	if obs["fim.pkg_provider"].Value != "apk" || obs["fim.pkg_verified_count"].Value != "2" || obs["fim.pkg_mismatch_count"].Value != "1" {
		t.Fatalf("unexpected APK integrity result: provider=%s verified=%s mismatch=%s", obs["fim.pkg_provider"].Value, obs["fim.pkg_verified_count"].Value, obs["fim.pkg_mismatch_count"].Value)
	}
}

func TestIntegrityProviderPacmanMtree(t *testing.T) {
	good := []byte("arch-sudo-bin")
	sum := sha256.Sum256(good)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte("#mtree\n/set type=file uid=0 gid=0 mode=0755\n./usr/bin/sudo time=1700000000.0 size=13 sha256digest=" + hex.EncodeToString(sum[:]) + "\n./usr/bin/vi type=link link=ex\n"))
	_ = gz.Close()

	root := memReader{
		files: map[string][]byte{
			"var/lib/pacman/local/sudo-1.9.15-1/mtree": gzBuf.Bytes(),
			"usr/bin/sudo": good,
		},
		dirs: map[string][]string{
			"var/lib/pacman/local": {"sudo-1.9.15-1"},
		},
		links: map[string]string{
			"usr/bin/vi": "ex",
		},
	}
	res := (Collector{Root: root, BinaryRoot: root, HostID: "h1"}).Collect(context.Background())
	obs := obsMap(res)
	if obs["fim.pkg_provider"].Value != "pacman" || obs["fim.pkg_complete"].Value != "true" || obs["fim.pkg_mismatch_count"].Value != "0" || obs["fim.pkg_verified_count"].Value != "2" {
		t.Fatalf("unexpected pacman integrity result: %+v", obs)
	}
}

func TestIntegrityProviderRPMSQLiteAndUnsupportedBDB(t *testing.T) {
	// 1. Build a minimal valid RPM v3 header for package "sudo" with /usr/bin/sudo (SHA-256)
	good := []byte("rpm-sudo-elf-payload")
	goodSHA := sha256.Sum256(good)
	blob := buildTestRPMHeader("sudo", "/usr/bin/", "sudo", hex.EncodeToString(goodSHA[:]), 0o104755, 0)
	// Verify rpmdb.ParsePackageMeta also works on the same header!
	if meta, ok := rpmdb.ParsePackageMeta(blob); !ok || meta.Name != "sudo" || meta.Version != "1.9.15" {
		t.Fatalf("expected rpmdb.ParsePackageMeta sudo 1.9.15, got %+v (ok=%v)", meta, ok)
	}
	sqliteDB := buildTestRPMSQLiteDB(blob)

	root := memReader{
		files: map[string][]byte{
			"usr/lib/sysimage/rpm/rpmdb.sqlite": sqliteDB,
			"usr/bin/sudo":                      good,
		},
		dirs: map[string][]string{
			"usr/lib/sysimage/rpm": {"rpmdb.sqlite"},
		},
	}
	res := (Collector{Root: root, BinaryRoot: root, HostID: "h1"}).Collect(context.Background())
	obs := obsMap(res)
	if obs["fim.pkg_provider"].Value != "rpm-sqlite" || obs["fim.pkg_complete"].Value != "true" || obs["fim.pkg_verified_count"].Value != "1" || obs["fim.pkg_mismatch_count"].Value != "0" {
		t.Fatalf("unexpected rpm-sqlite clean result: provider=%s complete=%s verified=%s mismatch=%s reason=%s",
			obs["fim.pkg_provider"].Value, obs["fim.pkg_complete"].Value, obs["fim.pkg_verified_count"].Value, obs["fim.pkg_mismatch_count"].Value, obs["fim.pkg_incomplete_reason"].Value)
	}

	// Tampered binary -> mismatch=1
	root.files["usr/bin/sudo"] = []byte("TAMPERED-SUDO")
	resBad := (Collector{Root: root, BinaryRoot: root, HostID: "h1"}).Collect(context.Background())
	obsBad := obsMap(resBad)
	if obsBad["fim.pkg_mismatch_count"].Value != "1" {
		t.Fatalf("expected rpm-sqlite mismatch=1, got %+v", obsBad["fim.pkg_mismatch_count"])
	}

	// 2. Legacy BerkeleyDB (/var/lib/rpm/Packages without rpmdb.sqlite) -> rpm-unsupported-db, complete=false, mismatch=Unknown (NEVER PASS!)
	bdbRoot := memReader{
		dirs: map[string][]string{"var/lib/rpm": {"Packages"}},
	}
	resBDB := (Collector{Root: bdbRoot, BinaryRoot: bdbRoot, HostID: "h1"}).Collect(context.Background())
	obsBDB := obsMap(resBDB)
	if obsBDB["fim.pkg_provider"].Value != "rpm-unsupported-db" || obsBDB["fim.pkg_complete"].Value != "false" || obsBDB["fim.pkg_mismatch_count"].State != domain.Unknown {
		t.Fatalf("expected rpm-unsupported-db UNKNOWN, got %+v %+v %+v", obsBDB["fim.pkg_provider"], obsBDB["fim.pkg_complete"], obsBDB["fim.pkg_mismatch_count"])
	}
}

func TestCustomBaselineValidationHardening(t *testing.T) {
	dir := t.TempDir()
	root := memReader{files: map[string][]byte{"usr/bin/sudo": []byte("ok")}}

	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{"empty-manifest", `{"files":{}}`, "empty"},
		{"duplicate-key", `{"files":{"/usr/bin/sudo":"` + strings.Repeat("a", 64) + `","/usr/bin/sudo":"` + strings.Repeat("b", 64) + `"}}`, "duplicate"},
		{"relative-path", `{"files":{"usr/bin/sudo":"` + strings.Repeat("a", 64) + `"}}`, "invalid"},
		{"traversal-path", `{"files":{"/usr/../etc/passwd":"` + strings.Repeat("a", 64) + `"}}`, "invalid"},
		{"bad-hex", `{"files":{"/usr/bin/sudo":"not-a-valid-sha256"}}`, "invalid"},
		{"trailing-json", `{"files":{"/usr/bin/sudo":"` + strings.Repeat("a", 64) + `"}} {"extra":1}`, "trailing"},
		{"trailing-bracket", `{"files":{"/usr/bin/sudo":"` + strings.Repeat("a", 64) + `"}} ]`, "trailing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			b := (Collector{Root: root, BinaryRoot: root, BaselinePath: p, HostID: "h1"}).Collect(context.Background())
			obs := obsMap(b)
			if obs["fim.baseline_complete"].Value != "false" {
				t.Fatalf("%s: expected baseline_complete=false, got %+v", tc.name, obs["fim.baseline_complete"])
			}
		})
	}
}

// buildTestRPMHeader constructs a valid binary RPM v3 header blob.
func buildTestRPMHeader(pkgName, dirName, baseName, sha256Hex string, mode uint16, flags uint32) []byte {
	type entry struct {
		tag   uint32
		typ   uint32
		count uint32
		data  []byte
	}
	u32 := func(v uint32) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, v)
		return b
	}
	u16 := func(v uint16) []byte {
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, v)
		return b
	}
	entries := []entry{
		{rpmdb.TagName, rpmdb.TypeString, 1, append([]byte(pkgName), 0)},
		{rpmdb.TagVersion, rpmdb.TypeString, 1, []byte("1.9.15\x00")},
		{rpmdb.TagRelease, rpmdb.TypeString, 1, []byte("1.el9\x00")},
		{rpmdb.TagArch, rpmdb.TypeString, 1, []byte("x86_64\x00")},
		{rpmdb.TagFileDigestAlgo, rpmdb.TypeInt32, 1, u32(rpmHashSHA256)},
		{rpmdb.TagDirNames, rpmdb.TypeStringArray, 1, append([]byte(dirName), 0)},
		{rpmdb.TagBaseNames, rpmdb.TypeStringArray, 1, append([]byte(baseName), 0)},
		{rpmdb.TagFileDigests, rpmdb.TypeStringArray, 1, append([]byte(sha256Hex), 0)},
		{rpmdb.TagDirIndexes, rpmdb.TypeInt32, 1, u32(0)},
		{rpmdb.TagFileFlags, rpmdb.TypeInt32, 1, u32(flags)},
		{rpmdb.TagFileModes, rpmdb.TypeInt16, 1, u16(mode)},
	}
	var store bytes.Buffer
	var idx bytes.Buffer
	for _, e := range entries {
		// Align int32 to 4 bytes, int16 to 2 bytes
		if e.typ == rpmdb.TypeInt32 {
			for store.Len()%4 != 0 {
				store.WriteByte(0)
			}
		} else if e.typ == rpmdb.TypeInt16 {
			for store.Len()%2 != 0 {
				store.WriteByte(0)
			}
		}
		off := uint32(store.Len())
		store.Write(e.data)
		_ = binary.Write(&idx, binary.BigEndian, e.tag)
		_ = binary.Write(&idx, binary.BigEndian, e.typ)
		_ = binary.Write(&idx, binary.BigEndian, off)
		_ = binary.Write(&idx, binary.BigEndian, e.count)
	}
	var hdr bytes.Buffer
	_ = binary.Write(&hdr, binary.BigEndian, uint32(len(entries)))
	_ = binary.Write(&hdr, binary.BigEndian, uint32(store.Len()))
	hdr.Write(idx.Bytes())
	hdr.Write(store.Bytes())
	return hdr.Bytes()
}

// buildTestRPMSQLiteDB creates a valid 2-page 4096-byte SQLite3 database with
// sqlite_master on page 1 pointing to table "Packages" on page 2 containing blob.
func buildTestRPMSQLiteDB(blob []byte) []byte {
	const pageSize = 4096
	db := make([]byte, pageSize*2)
	copy(db[0:16], []byte("SQLite format 3\x00"))
	binary.BigEndian.PutUint16(db[16:18], pageSize)
	db[18], db[19] = 1, 1
	db[20] = 0 // reserved
	db[21], db[22], db[23] = 64, 32, 32

	encodeVarint := func(v uint64) []byte {
		if v < 0x80 {
			return []byte{byte(v)}
		}
		var tmp [9]byte
		i := 8
		tmp[i] = byte(v & 0x7f)
		v >>= 7
		for v > 0 {
			i--
			tmp[i] = byte(v&0x7f) | 0x80
			v >>= 7
		}
		return tmp[i:]
	}
	buildRecord := func(cols ...any) []byte {
		var hdr, body bytes.Buffer
		for _, c := range cols {
			switch v := c.(type) {
			case string:
				hdr.Write(encodeVarint(uint64(len(v)*2 + 13)))
				body.WriteString(v)
			case []byte:
				hdr.Write(encodeVarint(uint64(len(v)*2 + 12)))
				body.Write(v)
			case int64:
				hdr.Write(encodeVarint(1))
				body.WriteByte(byte(v))
			}
		}
		hdrBytes := hdr.Bytes()
		hdrSize := uint64(len(hdrBytes) + 1)
		if hdrSize >= 128 {
			hdrSize++
		}
		var out bytes.Buffer
		out.Write(encodeVarint(hdrSize))
		out.Write(hdrBytes)
		out.Write(body.Bytes())
		return out.Bytes()
	}
	writeLeafPage := func(page []byte, hdrOff int, rec []byte) {
		var cell bytes.Buffer
		cell.Write(encodeVarint(uint64(len(rec))))
		cell.Write(encodeVarint(1)) // rowid = 1
		cell.Write(rec)
		cellBytes := cell.Bytes()
		cOff := pageSize - len(cellBytes)
		copy(page[cOff:], cellBytes)
		page[hdrOff] = 0x0d // leaf table B-tree
		binary.BigEndian.PutUint16(page[hdrOff+3:hdrOff+5], 1)
		binary.BigEndian.PutUint16(page[hdrOff+5:hdrOff+7], uint16(cOff))
		binary.BigEndian.PutUint16(page[hdrOff+8:hdrOff+10], uint16(cOff))
	}

	// Page 1: sqlite_master row ("table", "Packages", "Packages", rootpage=2, "CREATE TABLE Packages...")
	masterRec := buildRecord("table", "Packages", "Packages", int64(2), "CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB)")
	writeLeafPage(db[0:pageSize], 100, masterRec)

	// Page 2: Packages row (hnum=1, blob=rpmHeader)
	pkgRec := buildRecord(int64(1), blob)
	writeLeafPage(db[pageSize:pageSize*2], 0, pkgRec)
	return db
}

func FuzzParseRPMHeaderEntries(f *testing.F) {
	f.Add(buildTestRPMHeader("sudo", "/usr/bin/", "sudo", strings.Repeat("a", 64), 0o104755, 0))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseRPMHeaderEntries(data, map[string]bool{})
		_, _ = rpmdb.ParsePackageMeta(data)
	})
}

func FuzzExtractRPMSQLite(f *testing.F) {
	f.Add(buildTestRPMSQLiteDB(buildTestRPMHeader("sudo", "/usr/bin/", "sudo", strings.Repeat("a", 64), 0o104755, 0)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = rpmdb.ExtractSQLiteHeaderBlobs(context.Background(), data)
	})
}

func TestIntegrityProviderMtreeEscapesAndScannerErrorsFailClosed(t *testing.T) {
	if got := unescapeMtreePath(`usr/bin/my\040tool\043v1\134x\011y`); got != "usr/bin/my tool#v1\\x\ty" {
		t.Errorf("unescapeMtreePath = %q, want %q", got, "usr/bin/my tool#v1\\x\ty")
	}

	oversized := strings.Repeat("a", 600*1024)
	validHash := strings.Repeat("b", 64)

	_, pacInv := parsePacmanMtree("sudo", "#mtree\n./usr/bin/sudo type=file sha256digest="+validHash+"\n#"+oversized+"\n", map[string]bool{})
	if len(pacInv) == 0 {
		t.Error("expected oversized pacman mtree line to record invalid entry (fail closed)")
	}

	_, apkInv := parseAPKIntegrityEntries("P:busybox\nF:bin\nR:busybox\nZ:Q1" + base64.StdEncoding.EncodeToString(make([]byte, 20)) + "\n" + oversized + "\n")
	if len(apkInv) == 0 {
		t.Error("expected oversized APK db line to record invalid entry (fail closed)")
	}
}
