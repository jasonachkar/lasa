//go:build linux

package rpmdb

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/adler32"
	"os"
	"path/filepath"
	"testing"
)

// buildSyntheticNDB constructs a valid RPM NDB Packages.db image containing the
// given raw RPM header blobs.
func buildSyntheticNDB(blobs [][]byte) []byte {
	slotPages := uint32(1)
	buf := make([]byte, int(slotPages)*ndbSlotPageBytes)
	binary.LittleEndian.PutUint32(buf[0:4], ndbHeaderMagic)
	binary.LittleEndian.PutUint32(buf[4:8], ndbVersion0)
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	binary.LittleEndian.PutUint32(buf[12:16], slotPages)

	// Initialize all slot entries with valid "Slot" magic.
	for off := ndbHeaderSize; off+ndbSlotSize <= len(buf); off += ndbSlotSize {
		binary.LittleEndian.PutUint32(buf[off:off+4], ndbSlotMagic)
	}

	for i, payload := range blobs {
		pkgIdx := uint32(i + 1)
		blkOff := uint32(len(buf) / ndbBlockSize)
		rawLen := ndbBlobHeadSize + len(payload) + ndbBlobTailSize
		paddedLen := ((rawLen + ndbBlockSize - 1) / ndbBlockSize) * ndbBlockSize
		blkCnt := uint32(paddedLen / ndbBlockSize)

		slotOff := ndbHeaderSize + i*ndbSlotSize
		binary.LittleEndian.PutUint32(buf[slotOff:slotOff+4], ndbSlotMagic)
		binary.LittleEndian.PutUint32(buf[slotOff+4:slotOff+8], pkgIdx)
		binary.LittleEndian.PutUint32(buf[slotOff+8:slotOff+12], blkOff)
		binary.LittleEndian.PutUint32(buf[slotOff+12:slotOff+16], blkCnt)

		rec := make([]byte, paddedLen)
		binary.LittleEndian.PutUint32(rec[0:4], ndbBlobStartMag)
		binary.LittleEndian.PutUint32(rec[4:8], pkgIdx)
		binary.LittleEndian.PutUint32(rec[8:12], 1)
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(payload)))
		copy(rec[16:16+len(payload)], payload)
		tOff := paddedLen - ndbBlobTailSize
		binary.LittleEndian.PutUint32(rec[tOff:tOff+4], adler32.Checksum(rec[:tOff]))
		binary.LittleEndian.PutUint32(rec[tOff+4:tOff+8], uint32(len(payload)))
		binary.LittleEndian.PutUint32(rec[tOff+8:tOff+12], ndbBlobEndMag)
		buf = append(buf, rec...)
	}
	return buf
}

func buildMinimalRPMHeader(name, ver, rel, arch string) []byte {
	type entry struct {
		tag   uint32
		typ   uint32
		count uint32
		data  []byte
	}
	entries := []entry{
		{TagName, TypeString, 1, append([]byte(name), 0)},
		{TagVersion, TypeString, 1, append([]byte(ver), 0)},
		{TagRelease, TypeString, 1, append([]byte(rel), 0)},
		{TagArch, TypeString, 1, append([]byte(arch), 0)},
	}
	var store bytes.Buffer
	var idx bytes.Buffer
	for _, e := range entries {
		off := uint32(store.Len())
		store.Write(e.data)
		var rec [16]byte
		binary.BigEndian.PutUint32(rec[0:4], e.tag)
		binary.BigEndian.PutUint32(rec[4:8], e.typ)
		binary.BigEndian.PutUint32(rec[8:12], off)
		binary.BigEndian.PutUint32(rec[12:16], e.count)
		idx.Write(rec[:])
	}
	var out bytes.Buffer
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(entries)))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(store.Len()))
	out.Write(hdr[:])
	out.Write(idx.Bytes())
	out.Write(store.Bytes())
	return out.Bytes()
}

func TestExtractNDBHeaderBlobsAndReadRPMDB(t *testing.T) {
	b1 := buildMinimalRPMHeader("openssl", "3.1.4", "150600.5.12.1", "aarch64")
	b2 := buildMinimalRPMHeader("sudo", "1.9.15p5", "150600.1.2", "aarch64")
	ndb := buildSyntheticNDB([][]byte{b1, b2})

	root := t.TempDir()
	dbPath := filepath.Join(root, "usr", "lib", "sysimage", "rpm", "Packages.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, ndb, 0o644); err != nil {
		t.Fatal(err)
	}

	gotBytes, format, gotPath, err := ReadRPMDB(root, nil)
	if err != nil {
		t.Fatalf("ReadRPMDB failed: %v", err)
	}
	if format != "ndb" || gotPath != "/usr/lib/sysimage/rpm/Packages.db" {
		t.Fatalf("unexpected format=%q path=%q", format, gotPath)
	}

	blobs, err := ExtractHeaderBlobs(context.Background(), format, gotBytes)
	if err != nil {
		t.Fatalf("ExtractHeaderBlobs(ndb) failed: %v", err)
	}
	if len(blobs) != 2 {
		t.Fatalf("expected 2 blobs, got %d", len(blobs))
	}
	m1, ok1 := ParsePackageMeta(blobs[0])
	m2, ok2 := ParsePackageMeta(blobs[1])
	if !ok1 || m1.Name != "openssl" || m1.Version != "3.1.4" || m1.Release != "150600.5.12.1" {
		t.Fatalf("unexpected pkg 1: %+v ok=%v", m1, ok1)
	}
	if !ok2 || m2.Name != "sudo" || m2.Version != "1.9.15p5" {
		t.Fatalf("unexpected pkg 2: %+v ok=%v", m2, ok2)
	}
}

func TestExtractNDBRejectsMalformedCorruptAndSymlink(t *testing.T) {
	valid := buildSyntheticNDB([][]byte{buildMinimalRPMHeader("bash", "5.2", "1", "x86_64")})

	// 1. Truncated / bad magic / bad version / bad slotnpages
	if _, err := ExtractNDBHeaderBlobs(context.Background(), []byte("short")); err == nil {
		t.Fatal("expected error for short NDB")
	}
	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'X'
	if _, err := ExtractNDBHeaderBlobs(context.Background(), badMagic); err == nil {
		t.Fatal("expected error for bad NDB magic")
	}
	badVer := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badVer[4:8], 9)
	if _, err := ExtractNDBHeaderBlobs(context.Background(), badVer); err == nil {
		t.Fatal("expected error for unsupported NDB version")
	}
	badPages := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badPages[12:16], 0)
	if _, err := ExtractNDBHeaderBlobs(context.Background(), badPages); err == nil {
		t.Fatal("expected error for zero slotnpages")
	}

	// 2. Corrupt payload byte -> Adler-32 mismatch
	badChecksum := append([]byte(nil), valid...)
	badChecksum[4096+20] ^= 0xff
	if _, err := ExtractNDBHeaderBlobs(context.Background(), badChecksum); err == nil {
		t.Fatal("expected error for corrupted blob adler32")
	}

	// 3. Duplicate pkgidx in second slot
	dupSlot := append([]byte(nil), valid...)
	copy(dupSlot[ndbHeaderSize+ndbSlotSize:ndbHeaderSize+2*ndbSlotSize], dupSlot[ndbHeaderSize:ndbHeaderSize+ndbSlotSize])
	if _, err := ExtractNDBHeaderBlobs(context.Background(), dupSlot); err == nil {
		t.Fatal("expected error for duplicate pkgidx")
	}

	// 4. Corrupt blob end magic
	badEnd := append([]byte(nil), valid...)
	idx := bytes.Index(badEnd, []byte("BlbE"))
	if idx < 0 {
		t.Fatal("expected BlbE in fixture")
	}
	badEnd[idx] = 'Z'
	if _, err := ExtractNDBHeaderBlobs(context.Background(), badEnd); err == nil {
		t.Fatal("expected error for bad BlbE magic")
	}

	// 5. Symlinked Packages.db must be rejected by ReadNDB
	symRoot := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.db")
	_ = os.WriteFile(outside, valid, 0o644)
	dbDir := filepath.Join(symRoot, "var", "lib", "rpm")
	_ = os.MkdirAll(dbDir, 0o755)
	_ = os.Symlink(outside, filepath.Join(dbDir, "Packages.db"))
	if _, _, err := ReadNDB(symRoot, nil); err == nil {
		t.Fatal("expected symlinked Packages.db to be rejected")
	}

	// 6. Context cancellation
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ExtractNDBHeaderBlobs(cctx, valid); err == nil {
		t.Fatal("expected context canceled error")
	}
}

func FuzzExtractNDBHeaderBlobs(f *testing.F) {
	f.Add(buildSyntheticNDB([][]byte{buildMinimalRPMHeader("glibc", "2.38", "1", "x86_64")}))
	f.Add([]byte("RpmP\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractNDBHeaderBlobs(context.Background(), data)
	})
}
