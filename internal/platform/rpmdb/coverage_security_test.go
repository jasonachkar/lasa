//go:build linux

package rpmdb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeLinuxReader struct {
	files map[string][]byte
	errs  map[string]error
}

func (f fakeLinuxReader) Read(p string) ([]byte, error) {
	if err, ok := f.errs[p]; ok {
		return nil, err
	}
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (f fakeLinuxReader) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (f fakeLinuxReader) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrNotExist
}

func encodeSQLiteVarint(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	if v > 0x00ffffffffffffff {
		var out [9]byte
		out[8] = byte(v & 0xff)
		v >>= 8
		for i := 7; i >= 0; i-- {
			out[i] = byte(v&0x7f) | 0x80
			v >>= 7
		}
		return out[:]
	}
	var tmp [9]byte
	n := 0
	for v > 0 {
		tmp[n] = byte(v & 0x7f)
		v >>= 7
		n++
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		b := tmp[n-1-i]
		if i < n-1 {
			b |= 0x80
		}
		out[i] = b
	}
	return out
}

func buildSQLiteRecord(serialTypes []uint64, values [][]byte) []byte {
	var body bytes.Buffer
	for _, st := range serialTypes {
		body.Write(encodeSQLiteVarint(st))
	}
	// Header size includes the varint length of headerSize itself.
	hdrLen := uint64(body.Len() + 1)
	if len(encodeSQLiteVarint(hdrLen)) > 1 {
		hdrLen = uint64(body.Len() + len(encodeSQLiteVarint(uint64(body.Len()+2))))
	}
	var out bytes.Buffer
	out.Write(encodeSQLiteVarint(hdrLen))
	out.Write(body.Bytes())
	for _, v := range values {
		out.Write(v)
	}
	return out.Bytes()
}

func buildSQLiteHeader(pageSize int, reserved byte) []byte {
	hdr := make([]byte, 100)
	copy(hdr[:16], "SQLite format 3\x00")
	ps := uint16(pageSize)
	if pageSize == 65536 {
		ps = 1
	}
	binary.BigEndian.PutUint16(hdr[16:18], ps)
	hdr[20] = reserved
	return hdr
}

func writeLeafPage(page []byte, hdrOff int, cells [][]byte) {
	page[hdrOff] = 0x0d
	binary.BigEndian.PutUint16(page[hdrOff+3:hdrOff+5], uint16(len(cells)))
	ptrOff := hdrOff + 8
	cellCursor := len(page)
	for i, c := range cells {
		cellCursor -= len(c)
		copy(page[cellCursor:cellCursor+len(c)], c)
		binary.BigEndian.PutUint16(page[ptrOff+i*2:ptrOff+i*2+2], uint16(cellCursor))
	}
}

func makeInlineLeafCell(rowID uint64, rec []byte) []byte {
	var b bytes.Buffer
	b.Write(encodeSQLiteVarint(uint64(len(rec))))
	b.Write(encodeSQLiteVarint(rowID))
	b.Write(rec)
	return b.Bytes()
}

func buildRPMHeaderBlob(withMagic bool, entries []struct {
	tag  uint32
	typ  uint32
	data []byte
}) []byte {
	var store bytes.Buffer
	type idx struct {
		tag, typ, off, cnt uint32
	}
	idxs := make([]idx, 0, len(entries))
	for _, e := range entries {
		off := uint32(store.Len())
		store.Write(e.data)
		idxs = append(idxs, idx{tag: e.tag, typ: e.typ, off: off, cnt: 1})
	}
	var out bytes.Buffer
	if withMagic {
		out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	}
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

func TestReadSQLiteDBPathsAndSecurity(t *testing.T) {
	// 1. Primary path under rootPath (/usr/lib/sysimage/rpm/rpmdb.sqlite).
	root1 := t.TempDir()
	p1 := filepath.Join(root1, "usr", "lib", "sysimage", "rpm", "rpmdb.sqlite")
	if err := os.MkdirAll(filepath.Dir(p1), 0o755); err != nil {
		t.Fatal(err)
	}
	want1 := []byte("SQLite format 3\x00primary")
	if err := os.WriteFile(p1, want1, 0o644); err != nil {
		t.Fatal(err)
	}
	got, src, err := ReadSQLiteDB(root1, nil)
	if err != nil || src != "/usr/lib/sysimage/rpm/rpmdb.sqlite" || !bytes.Equal(got, want1) {
		t.Fatalf("primary read failed: src=%q err=%v len=%d", src, err, len(got))
	}

	// 2. Fallback path under rootPath (/var/lib/rpm/rpmdb.sqlite).
	root2 := t.TempDir()
	p2 := filepath.Join(root2, "var", "lib", "rpm", "rpmdb.sqlite")
	if err := os.MkdirAll(filepath.Dir(p2), 0o755); err != nil {
		t.Fatal(err)
	}
	want2 := []byte("SQLite format 3\x00fallback")
	if err := os.WriteFile(p2, want2, 0o644); err != nil {
		t.Fatal(err)
	}
	got, src, err = ReadSQLiteDB(root2, nil)
	if err != nil || src != "/var/lib/rpm/rpmdb.sqlite" || !bytes.Equal(got, want2) {
		t.Fatalf("fallback read failed: src=%q err=%v", src, err)
	}

	// 3. Symlink rejection on rootPath returns an error instead of following symlink.
	root3 := t.TempDir()
	outside := filepath.Join(t.TempDir(), "escape.sqlite")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(root3, "var", "lib", "rpm")
	if err := os.MkdirAll(symDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symDir, "rpmdb.sqlite")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadSQLiteDB(root3, nil); err == nil {
		t.Fatal("expected symlinked rpmdb.sqlite to be rejected")
	}

	// 4. Absent database returns (nil, "", nil).
	got, src, err = ReadSQLiteDB(t.TempDir(), nil)
	if err != nil || src != "" || got != nil {
		t.Fatalf("expected nil/empty/nil for absent DB, got len=%d src=%q err=%v", len(got), src, err)
	}

	// 5. Fallback via linux.Reader interface (hit, non-ErrNotExist error, and absent).
	fr := fakeLinuxReader{
		files: map[string][]byte{"var/lib/rpm/rpmdb.sqlite": []byte("reader-db")},
	}
	got, src, err = ReadSQLiteDB("", fr)
	if err != nil || src != "/var/lib/rpm/rpmdb.sqlite" || string(got) != "reader-db" {
		t.Fatalf("reader fallback failed: src=%q err=%v", src, err)
	}

	frErr := fakeLinuxReader{
		errs: map[string]error{"usr/lib/sysimage/rpm/rpmdb.sqlite": errors.New("permission denied")},
	}
	if _, _, err := ReadSQLiteDB("", frErr); err == nil {
		t.Fatal("expected reader error to propagate")
	}

	got, src, err = ReadSQLiteDB("", fakeLinuxReader{})
	if err != nil || src != "" || got != nil {
		t.Fatalf("expected absent reader DB to return nil, got src=%q err=%v", src, err)
	}
}

func TestExtractSQLiteHeaderBlobsInteriorAndOverflow(t *testing.T) {
	const pageSize = 512
	// Build a 6-page DB:
	// Page 1: sqlite_master leaf with an unrelated table + Packages table at root page 2.
	// Page 2: interior B-tree page pointing to left child page 3 and right child page 4 (plus a duplicate/invalid cell to exercise bounds).
	// Page 3: leaf page with an inline RPM header blob + a short blob (<16) + a malformed record.
	// Page 4: leaf page with an overflow RPM header blob spanning overflow pages 5 and 6.
	db := make([]byte, pageSize*6)
	copy(db[:100], buildSQLiteHeader(pageSize, 0))

	// sqlite_master cells on page 1:
	// Row 1: short record (<4 cols) to exercise skip
	shortRec := buildSQLiteRecord([]uint64{13 + 2*5}, [][]byte{[]byte("table")})
	// Row 2: unrelated table
	otherRec := buildSQLiteRecord(
		[]uint64{13 + 2*5, 13 + 2*4, 13 + 2*4, 1},
		[][]byte{[]byte("table"), []byte("Name"), []byte("Name"), {3}},
	)
	// Row 3: Packages table rooted at page 2
	pkgMasterRec := buildSQLiteRecord(
		[]uint64{13 + 2*5, 13 + 2*8, 13 + 2*8, 1},
		[][]byte{[]byte("table"), []byte("Packages"), []byte("Packages"), {2}},
	)
	writeLeafPage(db[0:pageSize], 100, [][]byte{
		makeInlineLeafCell(1, shortRec),
		makeInlineLeafCell(2, otherRec),
		makeInlineLeafCell(3, pkgMasterRec),
	})

	// Page 2: interior table B-tree page (0x05)
	p2 := db[pageSize : 2*pageSize]
	p2[0] = 0x05
	binary.BigEndian.PutUint16(p2[3:5], 2)  // 2 cells: one valid (leftChild=3), one out-of-bounds offset
	binary.BigEndian.PutUint32(p2[8:12], 4) // rightChild = page 4
	// Cell 0 at offset 490: leftChild=3, key=1
	binary.BigEndian.PutUint16(p2[12:14], 490)
	binary.BigEndian.PutUint32(p2[490:494], 3)
	p2[494] = 1
	// Cell 1 at offset 510 (cOff+4 > 512 -> skipped safely)
	binary.BigEndian.PutUint16(p2[14:16], 510)

	// Page 3: leaf with inline RPM blob + short blob + non-blob record
	inlineBlob := buildRPMHeaderBlob(true, []struct {
		tag  uint32
		typ  uint32
		data []byte
	}{
		{TagName, TypeString, []byte("openssl\x00")},
		{TagVersion, TypeString, []byte("3.2.1\x00")},
		{TagRelease, TypeString, []byte("1.el9\x00")},
		{TagArch, TypeString, []byte("x86_64\x00")},
	})
	recInline := buildSQLiteRecord([]uint64{1, 12 + 2*uint64(len(inlineBlob))}, [][]byte{{1}, inlineBlob})
	recShortBlob := buildSQLiteRecord([]uint64{12 + 2*4}, [][]byte{[]byte("tiny")})
	recBad := []byte{0xff, 0xff} // malformed record
	writeLeafPage(db[2*pageSize:3*pageSize], 0, [][]byte{
		makeInlineLeafCell(1, recInline),
		makeInlineLeafCell(2, recShortBlob),
		makeInlineLeafCell(3, recBad),
	})

	// Page 4: leaf with overflow cell (payload > usableSize-35 = 477) spanning pages 5 & 6.
	bigData := bytes.Repeat([]byte("A"), 600)
	bigData = append(bigData, 0)
	ovBlob := buildRPMHeaderBlob(false, []struct {
		tag  uint32
		typ  uint32
		data []byte
	}{
		{TagName, TypeString, []byte("bigpkg\x00")},
		{TagVersion, TypeString, []byte("1.0\x00")},
		{TagSourceRPM, TypeString, bigData},
	})
	ovRec := buildSQLiteRecord([]uint64{12 + 2*uint64(len(ovBlob))}, [][]byte{ovBlob})
	usable := pageSize
	x := usable - 35
	m := ((usable - 12) * 32 / 255) - 23
	k := m + ((len(ovRec) - m) % (usable - 4))
	local := m
	if k <= x {
		local = k
	}
	var ovCell bytes.Buffer
	ovCell.Write(encodeSQLiteVarint(uint64(len(ovRec))))
	ovCell.Write(encodeSQLiteVarint(10))
	ovCell.Write(ovRec[:local])
	_ = binary.Write(&ovCell, binary.BigEndian, uint32(5)) // first overflow page = 5
	writeLeafPage(db[3*pageSize:4*pageSize], 0, [][]byte{ovCell.Bytes()})

	// Fill overflow page 5 -> next page 6, and page 6 -> next 0.
	rem := ovRec[local:]
	chunk := usable - 4
	p5 := db[4*pageSize : 5*pageSize]
	if len(rem) > chunk {
		binary.BigEndian.PutUint32(p5[0:4], 6)
		copy(p5[4:], rem[:chunk])
		p6 := db[5*pageSize : 6*pageSize]
		binary.BigEndian.PutUint32(p6[0:4], 0)
		copy(p6[4:], rem[chunk:])
	} else {
		binary.BigEndian.PutUint32(p5[0:4], 0)
		copy(p5[4:], rem)
	}

	blobs, err := ExtractSQLiteHeaderBlobs(context.Background(), db)
	if err != nil {
		t.Fatalf("ExtractSQLiteHeaderBlobs failed: %v", err)
	}
	if len(blobs) != 2 {
		t.Fatalf("expected 2 RPM header blobs (inline + overflow), got %d", len(blobs))
	}
	m1, ok := ParsePackageMeta(blobs[0])
	if !ok || m1.Name != "openssl" || m1.Version != "3.2.1" || m1.Release != "1.el9" || m1.Arch != "x86_64" {
		t.Fatalf("unexpected inline package meta: %+v ok=%v", m1, ok)
	}
	m2, ok := ParsePackageMeta(blobs[1])
	if !ok || m2.Name != "bigpkg" || m2.Version != "1.0" || len(m2.SourceRPM) != 600 {
		t.Fatalf("unexpected overflow package meta: %+v ok=%v", m2, ok)
	}
}

func TestExtractSQLiteHeaderBlobsEdgeAndSecurityCases(t *testing.T) {
	// Invalid magic / too short
	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), []byte("not sqlite")); err == nil {
		t.Fatal("expected error for invalid magic")
	}
	// Invalid page size (non power of two)
	badPS := make([]byte, 1024)
	copy(badPS[:100], buildSQLiteHeader(1000, 0))
	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), badPS); err == nil {
		t.Fatal("expected error for invalid page size 1000")
	}
	// Invalid usable size (< 480)
	badUsable := make([]byte, 512)
	copy(badUsable[:100], buildSQLiteHeader(512, 60))
	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), badUsable); err == nil {
		t.Fatal("expected error for invalid usable page size")
	}
	// totalPages == 0 (len < pageSize)
	shortDB := make([]byte, 200)
	copy(shortDB[:100], buildSQLiteHeader(512, 0))
	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), shortDB); err == nil {
		t.Fatal("expected error for 0 total pages")
	}
	// 65536 page size encoding (raw uint16 == 1) with no Packages table
	bigPageDB := make([]byte, 65536)
	copy(bigPageDB[:100], buildSQLiteHeader(65536, 0))
	bigPageDB[100] = 0x0d
	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), bigPageDB); err == nil {
		t.Fatal("expected error when Packages table is absent")
	}
	// Cancelled context during sqlite_master walk
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ExtractSQLiteHeaderBlobs(ctx, bigPageDB); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	// Packages table points to out-of-bounds root page -> read Packages table error
	oobDB := make([]byte, 512)
	copy(oobDB[:100], buildSQLiteHeader(512, 0))
	oobRec := buildSQLiteRecord(
		[]uint64{13 + 2*5, 13 + 2*8, 13 + 2*8, 1},
		[][]byte{[]byte("table"), []byte("Packages"), []byte("Packages"), {9}},
	)
	writeLeafPage(oobDB, 100, [][]byte{makeInlineLeafCell(1, oobRec)})
	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), oobDB); err == nil {
		t.Fatal("expected error for out-of-bounds Packages root page")
	}
}

func TestReadSQLiteLeafCellAndWalkSecurityDefenses(t *testing.T) {
	const pageSize = 512
	db := make([]byte, pageSize*3)
	copy(db[:100], buildSQLiteHeader(pageSize, 0))

	// Invalid payload size (0 and > 16 MiB)
	if _, err := readSQLiteLeafCell(db, db[:pageSize], 100, pageSize, pageSize); err == nil {
		t.Fatal("expected error for 0 payload size")
	}
	oversizeCell := append(encodeSQLiteVarint(17<<20), 1)
	if _, err := readSQLiteLeafCell(db, oversizeCell, 0, pageSize, pageSize); err == nil {
		t.Fatal("expected error for >16MiB payload")
	}
	// Invalid rowid varint (truncated)
	if _, err := readSQLiteLeafCell(db, []byte{10, 0x80}, 0, pageSize, pageSize); err == nil {
		t.Fatal("expected error for truncated rowid varint")
	}
	// Truncated inline cell (p=50 <= x=477, but pos+50 > usableSize=512)
	truncInlinePage := make([]byte, pageSize)
	truncInlinePage[490] = 50
	truncInlinePage[491] = 1
	if _, err := readSQLiteLeafCell(db, truncInlinePage, 490, pageSize, pageSize); err == nil {
		t.Fatal("expected error for truncated inline cell")
	}
	// Truncated overflow cell header (pos+local+4 > usableSize)
	ovHdrPage := make([]byte, pageSize)
	copy(ovHdrPage[490:], append(encodeSQLiteVarint(600), 1))
	if _, err := readSQLiteLeafCell(db, ovHdrPage, 490, pageSize, pageSize); err == nil {
		t.Fatal("expected error for truncated overflow header")
	}

	// Overflow cycle detection (page 2 -> page 2) & k > x branch (local = m)
	// For usableSize=512: x=477, m=39, usable-4=508. Pick p=1020 so:
	// k = 39 + ((1020 - 39) % 508) = 39 + 473 = 512 > 477 -> local = m = 39,
	// and remaining 981 bytes requires >1 overflow page so page 2 -> page 2 trips cycle detection!
	cycDB := make([]byte, pageSize*3)
	var cycCell bytes.Buffer
	cycCell.Write(encodeSQLiteVarint(1020))
	cycCell.Write(encodeSQLiteVarint(1))
	cycCell.Write(make([]byte, 39))
	_ = binary.Write(&cycCell, binary.BigEndian, uint32(2)) // overflow page 2
	// Page 2 points back to itself (cycle!)
	binary.BigEndian.PutUint32(cycDB[pageSize:pageSize+4], 2)
	if _, err := readSQLiteLeafCell(cycDB, cycCell.Bytes(), 0, pageSize, pageSize); err == nil {
		t.Fatal("expected error on overflow page cycle")
	}

	// Overflow page out of bounds (page 99)
	var oobOv bytes.Buffer
	oobOv.Write(encodeSQLiteVarint(512))
	oobOv.Write(encodeSQLiteVarint(1))
	oobOv.Write(make([]byte, 39))
	_ = binary.Write(&oobOv, binary.BigEndian, uint32(99))
	if _, err := readSQLiteLeafCell(cycDB, oobOv.Bytes(), 0, pageSize, pageSize); err == nil {
		t.Fatal("expected error on out-of-bounds overflow page")
	}

	// Incomplete overflow payload (ovPage terminates early with 0)
	var incOv bytes.Buffer
	incOv.Write(encodeSQLiteVarint(1000))
	incOv.Write(encodeSQLiteVarint(1))
	incOv.Write(make([]byte, 39))
	_ = binary.Write(&incOv, binary.BigEndian, uint32(2))
	binary.BigEndian.PutUint32(cycDB[pageSize:pageSize+4], 0)
	if _, err := readSQLiteLeafCell(cycDB, incOv.Bytes(), 0, pageSize, pageSize); err == nil {
		t.Fatal("expected error on incomplete overflow payload")
	}

	// Interior B-tree cycle (page 1 -> page 1) & page=0 skipped cleanly without infinite loop
	cycWalk := make([]byte, pageSize)
	copy(cycWalk[:100], buildSQLiteHeader(pageSize, 0))
	cycWalk[100] = 0x05
	binary.BigEndian.PutUint16(cycWalk[103:105], 1)
	binary.BigEndian.PutUint32(cycWalk[108:112], 0) // rightChild = 0 (ignored)
	binary.BigEndian.PutUint16(cycWalk[112:114], 400)
	binary.BigEndian.PutUint32(cycWalk[400:404], 1) // leftChild = 1 (already visited)
	recs, err := walkSQLiteTable(context.Background(), cycWalk, pageSize, pageSize, 1)
	if err != nil || len(recs) != 0 {
		t.Fatalf("expected cycle walk to terminate cleanly, recs=%d err=%v", len(recs), err)
	}

	// Leaf page with cOff >= usableSize skipped cleanly
	leafSkip := make([]byte, pageSize)
	leafSkip[0] = 0x0d
	binary.BigEndian.PutUint16(leafSkip[3:5], 1)
	binary.BigEndian.PutUint16(leafSkip[8:10], 512)
	recs, err = walkSQLiteTable(context.Background(), leafSkip, pageSize, pageSize, 1)
	if err != nil || len(recs) != 0 {
		t.Fatalf("expected leaf skip cleanly, recs=%d err=%v", len(recs), err)
	}
}

func TestDecodeSQLiteRecordAllSerialTypesAndErrors(t *testing.T) {
	// Exercise every valid serial type 0..9, 12 (blob), 13 (text), including negative int24 sign extension!
	rec := buildSQLiteRecord(
		[]uint64{0, 1, 2, 3, 3, 4, 5, 6, 7, 8, 9, 12 + 4, 13 + 6},
		[][]byte{
			nil,
			{0xfe},                         // int8(-2)
			{0xff, 0xf6},                   // int16(-10)
			{0x00, 0x01, 0x02},             // int24(+258)
			{0xff, 0xff, 0xfe},             // int24(-2)
			{0x00, 0x00, 0x01, 0x00},       // int32(256)
			{1, 2, 3, 4, 5, 6},             // int48
			{0, 0, 0, 0, 0, 0, 0x01, 0x02}, // int64(258)
			{0, 0, 0, 0, 0, 0, 0, 0},       // float64
			nil,                            // const 0
			nil,                            // const 1
			{0xde, 0xad},                   // 2-byte blob
			[]byte("abc"),                  // 3-byte text
		},
	)
	cols, ok := decodeSQLiteRecord(rec)
	if !ok || len(cols) != 13 {
		t.Fatalf("decodeSQLiteRecord failed: ok=%v len=%d", ok, len(cols))
	}
	if cols[0] != nil || cols[1].(int64) != -2 || cols[2].(int64) != -10 ||
		cols[3].(int64) != 258 || cols[4].(int64) != -2 || cols[5].(int64) != 256 ||
		cols[7].(int64) != 258 || cols[9].(int64) != 0 || cols[10].(int64) != 1 ||
		string(cols[11].([]byte)) != "\xde\xad" || cols[12].(string) != "abc" {
		t.Fatalf("unexpected decoded columns: %#v", cols)
	}

	// Malformed records: empty, oversized header, truncated serial type varint, reserved type 10, truncated values for every type.
	badCases := [][]byte{
		{},
		{0x00},             // hdrSize < n
		{0x50, 0x01},       // hdrSize > len
		{0x02, 0x80},       // unterminated varint in header
		{0x02, 10},         // reserved serial type 10
		{0x02, 1},          // truncated st=1
		{0x02, 2, 0x00},    // truncated st=2
		{0x02, 3, 0, 0},    // truncated st=3
		{0x02, 4, 0, 0, 0}, // truncated st=4
		{0x02, 5, 0, 0, 0}, // truncated st=5
		{0x02, 6, 0, 0, 0}, // truncated st=6
		{0x02, 7, 0, 0, 0}, // truncated st=7
		{0x02, 16, 0x01},   // truncated blob (needs 2 bytes)
		{0x02, 17, 'a'},    // truncated text (needs 2 bytes)
	}
	for i, bc := range badCases {
		if _, ok := decodeSQLiteRecord(bc); ok {
			t.Errorf("badCase[%d] unexpectedly succeeded", i)
		}
	}

	// Test 9-byte varint decoding and empty varint.
	v9, n9 := readSQLiteVarint([]byte{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x05})
	if n9 != 9 || v9 == 0 {
		t.Fatalf("expected 9-byte varint decode, got v=%d n=%d", v9, n9)
	}
	if v0, n0 := readSQLiteVarint(nil); v0 != 0 || n0 != 0 {
		t.Fatalf("expected (0,0) for empty varint, got (%d,%d)", v0, n0)
	}
}

func TestParsePackageMetaAndCStrHelpers(t *testing.T) {
	// Full metadata including Epoch > 0 and Epoch == 0 + out-of-bounds tag offset skipped.
	epochBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(epochBytes, 2)
	blob := buildRPMHeaderBlob(true, []struct {
		tag  uint32
		typ  uint32
		data []byte
	}{
		{TagName, TypeString, []byte("bash\x00")},
		{TagVersion, TypeString, []byte("5.1.8\x00")},
		{TagRelease, TypeString, []byte("9.el9\x00")},
		{TagEpoch, TypeInt32, epochBytes},
		{TagArch, TypeString, []byte("x86_64\x00")},
		{TagSourceRPM, TypeString, []byte("bash-5.1.8-9.el9.src.rpm\x00")},
	})
	meta, ok := ParsePackageMeta(blob)
	if !ok || meta.Epoch != "2" || meta.SourceRPM != "bash-5.1.8-9.el9.src.rpm" {
		t.Fatalf("unexpected meta: %+v ok=%v", meta, ok)
	}

	// Invalid blobs: too short, nindex=0, nindex>2048, truncated store, missing version.
	if _, ok := ParsePackageMeta([]byte{1, 2, 3}); ok {
		t.Fatal("expected short blob failure")
	}
	if _, ok := ParsePackageMeta(make([]byte, 16)); ok {
		t.Fatal("expected zero nindex failure")
	}
	missingVer := buildRPMHeaderBlob(false, []struct {
		tag  uint32
		typ  uint32
		data []byte
	}{{TagName, TypeString, []byte("onlyname\x00")}})
	if _, ok := ParsePackageMeta(missingVer); ok {
		t.Fatal("expected missing version to return false")
	}
	// Out-of-bounds dataOff in index entry is skipped safely.
	corruptOff := append([]byte(nil), blob...)
	// First index entry is at offset 8 (magic) + 8 (hdr) = 16; dataOff is at 16+8..16+12
	binary.BigEndian.PutUint32(corruptOff[24:28], 999999)
	if _, ok := ParsePackageMeta(corruptOff); ok {
		t.Fatal("expected corrupted TagName dataOff to leave Name empty and return false")
	}

	// ReadCStrAt and ReadCStrArray
	raw := []byte("alpha\x00beta\x00gamma")
	if got := ReadCStrAt(raw, 6); got != "beta" {
		t.Fatalf("ReadCStrAt got %q", got)
	}
	if got := ReadCStrAt(raw, 11); got != "gamma" {
		t.Fatalf("ReadCStrAt unterminated got %q", got)
	}
	arr := ReadCStrArray(raw, 0, 5)
	if len(arr) != 3 || arr[0] != "alpha" || arr[1] != "beta" || arr[2] != "gamma" {
		t.Fatalf("ReadCStrArray unexpected: %#v", arr)
	}
	// Oversized hsize header must return false without overflow.
	hugeHsize := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(hugeHsize[12:16], 0xffffffff)
	if _, ok := ParsePackageMeta(hugeHsize); ok {
		t.Fatal("expected oversized hsize header to be rejected")
	}
}

func TestWalkSQLiteTableFailsClosedOnCorruptLeafCell(t *testing.T) {
	const pageSize = 512
	db := make([]byte, pageSize*2)
	copy(db[:100], buildSQLiteHeader(pageSize, 0))
	// Page 1: Packages table at root page 2.
	pkgMasterRec := buildSQLiteRecord(
		[]uint64{13 + 2*5, 13 + 2*8, 13 + 2*8, 1},
		[][]byte{[]byte("table"), []byte("Packages"), []byte("Packages"), {2}},
	)
	writeLeafPage(db[0:pageSize], 100, [][]byte{makeInlineLeafCell(1, pkgMasterRec)})

	// Page 2: valid inline cell + corrupted/truncated inline cell (payload 200 at offset 490).
	p2 := db[pageSize : 2*pageSize]
	p2[0] = 0x0d
	binary.BigEndian.PutUint16(p2[3:5], 1)
	binary.BigEndian.PutUint16(p2[8:10], 490)
	copy(p2[490:], append(encodeSQLiteVarint(200), 1))

	if _, err := ExtractSQLiteHeaderBlobs(context.Background(), db); err == nil {
		t.Fatal("expected ExtractSQLiteHeaderBlobs to fail closed on corrupt leaf cell")
	}
}
