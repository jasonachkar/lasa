//go:build linux

// Package rpmdb provides a strictly read-only, zero-CGo, zero-subprocess
// parser for native RPM SQLite databases (rpmdb.sqlite) and RPM v3 header blobs.
package rpmdb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const (
	MaxDBBytes       = 128 << 20
	maxSQLitePages   = 32768
	maxOverflowPages = 256

	// Official RPM Header Tags (rpmtag.h)
	TagName           = 1000
	TagVersion        = 1001
	TagRelease        = 1002
	TagEpoch          = 1003
	TagArch           = 1022
	TagFileModes      = 1030
	TagFileDigests    = 1035
	TagFileFlags      = 1037
	TagSourceRPM      = 1044
	TagDirIndexes     = 1116
	TagBaseNames      = 1117
	TagDirNames       = 1118
	TagFileDigestAlgo = 5011

	// RPM Header field types
	TypeInt16       = 3
	TypeInt32       = 4
	TypeString      = 6
	TypeStringArray = 8
)

// PackageMeta holds normalized package identity extracted from an RPM header blob.
type PackageMeta struct {
	Name      string
	Epoch     string
	Version   string
	Release   string
	Arch      string
	SourceRPM string
}

// ReadSQLiteDB reads /usr/lib/sysimage/rpm/rpmdb.sqlite or /var/lib/rpm/rpmdb.sqlite
// beneath rootPath (using openat2 regular-file verification) or root Reader.
// Returns (nil, "", nil) if no rpmdb.sqlite exists.
func ReadSQLiteDB(rootPath string, root linux.Reader) ([]byte, string, error) {
	var readErr error
	for _, cand := range []string{"usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"} {
		if rootPath != "" {
			f, err := linux.OpenRegular(rootPath, cand)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					readErr = err
				}
				continue
			}
			data, rerr := io.ReadAll(io.LimitReader(f, MaxDBBytes+1))
			_ = f.Close()
			if rerr != nil {
				readErr = rerr
				continue
			}
			if int64(len(data)) > MaxDBBytes {
				return nil, "", errors.New("rpmdb.sqlite exceeds 128 MiB read budget")
			}
			return data, "/" + cand, nil
		}
		if root != nil {
			raw, err := root.Read(cand)
			if err == nil {
				if int64(len(raw)) > MaxDBBytes {
					return nil, "", errors.New("rpmdb.sqlite exceeds 128 MiB read budget")
				}
				return raw, "/" + cand, nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				readErr = err
			}
		}
	}
	return nil, "", readErr
}

// ExtractSQLiteHeaderBlobs parses a SQLite3 database image read-only and returns
// the raw RPM header blobs stored in the Packages table.
func ExtractSQLiteHeaderBlobs(ctx context.Context, db []byte) ([][]byte, error) {
	if len(db) < 100 || string(db[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("invalid SQLite3 database header")
	}
	pageSize := int(binary.BigEndian.Uint16(db[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || (pageSize&(pageSize-1)) != 0 {
		return nil, fmt.Errorf("invalid SQLite page size %d", pageSize)
	}
	usableSize := pageSize - int(db[20])
	if usableSize < 480 {
		return nil, errors.New("invalid SQLite usable page size")
	}
	totalPages := len(db) / pageSize
	if totalPages == 0 || totalPages > maxSQLitePages*4 {
		return nil, fmt.Errorf("SQLite page count %d out of bounds", totalPages)
	}

	masterRows, err := walkSQLiteTable(ctx, db, pageSize, usableSize, 1)
	if err != nil {
		return nil, fmt.Errorf("read sqlite_master: %w", err)
	}
	packagesRoot := 0
	for _, rec := range masterRows {
		cols, ok := decodeSQLiteRecord(rec)
		if !ok || len(cols) < 4 {
			continue
		}
		typ, _ := cols[0].(string)
		name, _ := cols[1].(string)
		if typ == "table" && name == "Packages" {
			if rp, ok := cols[3].(int64); ok && rp > 0 && rp <= int64(totalPages) {
				packagesRoot = int(rp)
				break
			}
		}
	}
	if packagesRoot == 0 {
		return nil, errors.New("packages table not found in rpmdb.sqlite")
	}

	pkgRows, err := walkSQLiteTable(ctx, db, pageSize, usableSize, packagesRoot)
	if err != nil {
		return nil, fmt.Errorf("read Packages table: %w", err)
	}
	var blobs [][]byte
	for _, rec := range pkgRows {
		cols, ok := decodeSQLiteRecord(rec)
		if !ok || len(cols) == 0 {
			continue
		}
		for _, c := range cols {
			if b, ok := c.([]byte); ok && len(b) >= 16 {
				blobs = append(blobs, b)
				break
			}
		}
	}
	return blobs, nil
}

// ParsePackageMeta extracts package name, epoch, version, release, arch, and
// source RPM from a single RPM v3 header blob.
func ParsePackageMeta(blob []byte) (PackageMeta, bool) {
	off := 0
	if len(blob) >= 16 && blob[0] == 0x8e && blob[1] == 0xad && blob[2] == 0xe8 && blob[3] == 0x01 {
		off = 8
	}
	if off+8 > len(blob) {
		return PackageMeta{}, false
	}
	nindexU := uint64(binary.BigEndian.Uint32(blob[off : off+4]))
	hsizeU := uint64(binary.BigEndian.Uint32(blob[off+4 : off+8]))
	if nindexU == 0 || nindexU > 2048 || hsizeU == 0 || hsizeU > MaxDBBytes || uint64(off)+8+nindexU*16+hsizeU > uint64(len(blob)) {
		return PackageMeta{}, false
	}
	nindex := int(nindexU)
	hsize := int(hsizeU)
	indexStart := off + 8
	store := blob[indexStart+nindex*16 : indexStart+nindex*16+hsize]

	var m PackageMeta
	for i := 0; i < nindex; i++ {
		eOff := indexStart + i*16
		tag := binary.BigEndian.Uint32(blob[eOff : eOff+4])
		typ := binary.BigEndian.Uint32(blob[eOff+4 : eOff+8])
		dataOff := int(binary.BigEndian.Uint32(blob[eOff+8 : eOff+12]))
		if dataOff < 0 || dataOff >= len(store) {
			continue
		}
		switch tag {
		case TagName:
			if typ == TypeString {
				m.Name = ReadCStrAt(store, dataOff)
			}
		case TagVersion:
			if typ == TypeString {
				m.Version = ReadCStrAt(store, dataOff)
			}
		case TagRelease:
			if typ == TypeString {
				m.Release = ReadCStrAt(store, dataOff)
			}
		case TagEpoch:
			if typ == TypeInt32 && dataOff+4 <= len(store) {
				ep := binary.BigEndian.Uint32(store[dataOff : dataOff+4])
				if ep > 0 {
					m.Epoch = strconv.FormatUint(uint64(ep), 10)
				}
			}
		case TagArch:
			if typ == TypeString {
				m.Arch = ReadCStrAt(store, dataOff)
			}
		case TagSourceRPM:
			if typ == TypeString {
				m.SourceRPM = ReadCStrAt(store, dataOff)
			}
		}
	}
	return m, m.Name != "" && m.Version != ""
}

// ReadCStrAt reads a NUL-terminated string starting at off in b.
func ReadCStrAt(b []byte, off int) string {
	end := off
	for end < len(b) && b[end] != 0 {
		end++
	}
	return string(b[off:end])
}

// ReadCStrArray reads count consecutive NUL-terminated strings starting at off.
func ReadCStrArray(b []byte, off, count int) []string {
	out := make([]string, 0, count)
	pos := off
	for i := 0; i < count && pos < len(b); i++ {
		end := pos
		for end < len(b) && b[end] != 0 {
			end++
		}
		out = append(out, string(b[pos:end]))
		pos = end + 1
	}
	return out
}

func walkSQLiteTable(ctx context.Context, db []byte, pageSize, usableSize, rootPage int) ([][]byte, error) {
	visited := map[int]bool{}
	queue := []int{rootPage}
	var records [][]byte

	for len(queue) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pg := queue[0]
		queue = queue[1:]
		if pg < 1 || visited[pg] {
			continue
		}
		if len(visited) >= maxSQLitePages {
			return nil, errors.New("SQLite page visit budget exceeded")
		}
		visited[pg] = true

		pgStart := (pg - 1) * pageSize
		if pgStart < 0 || pgStart+pageSize > len(db) {
			return nil, fmt.Errorf("SQLite page %d out of bounds", pg)
		}
		page := db[pgStart : pgStart+pageSize]
		hdrOff := 0
		if pg == 1 {
			hdrOff = 100
		}
		if hdrOff+8 > len(page) {
			return nil, errors.New("truncated SQLite page header")
		}
		pageType := page[hdrOff]
		cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))

		switch pageType {
		case 0x05: // Interior table B-tree page
			if hdrOff+12 > len(page) {
				return nil, errors.New("truncated interior B-tree header")
			}
			rightChild := int(binary.BigEndian.Uint32(page[hdrOff+8 : hdrOff+12]))
			ptrOff := hdrOff + 12
			for i := 0; i < cellCount; i++ {
				if ptrOff+i*2+2 > len(page) {
					break
				}
				cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
				if cOff+4 > len(page) {
					continue
				}
				leftChild := int(binary.BigEndian.Uint32(page[cOff : cOff+4]))
				queue = append(queue, leftChild)
			}
			queue = append(queue, rightChild)

		case 0x0d: // Leaf table B-tree page
			ptrOff := hdrOff + 8
			for i := 0; i < cellCount; i++ {
				if ptrOff+i*2+2 > len(page) {
					break
				}
				cOff := int(binary.BigEndian.Uint16(page[ptrOff+i*2 : ptrOff+i*2+2]))
				if cOff >= usableSize {
					continue
				}
				rec, err := readSQLiteLeafCell(db, page, cOff, pageSize, usableSize)
				if err != nil {
					return nil, fmt.Errorf("read SQLite leaf cell on page %d: %w", pg, err)
				}
				if len(rec) > 0 {
					records = append(records, rec)
				}
			}
		}
	}
	return records, nil
}

func readSQLiteLeafCell(db, page []byte, off, pageSize, usableSize int) ([]byte, error) {
	payloadSize, n1 := readSQLiteVarint(page[off:])
	if n1 == 0 || payloadSize <= 0 || payloadSize > 16<<20 {
		return nil, errors.New("invalid cell payload size")
	}
	_, n2 := readSQLiteVarint(page[off+n1:])
	if n2 == 0 {
		return nil, errors.New("invalid cell rowid")
	}
	pos := off + n1 + n2
	p := int(payloadSize)
	x := usableSize - 35
	if p <= x {
		if pos+p > usableSize {
			return nil, errors.New("truncated inline cell")
		}
		out := make([]byte, p)
		copy(out, page[pos:pos+p])
		return out, nil
	}
	m := ((usableSize - 12) * 32 / 255) - 23
	k := m + ((p - m) % (usableSize - 4))
	local := m
	if k <= x {
		local = k
	}
	if pos+local+4 > usableSize {
		return nil, errors.New("truncated overflow cell header")
	}
	out := make([]byte, 0, p)
	out = append(out, page[pos:pos+local]...)
	ovPage := int(binary.BigEndian.Uint32(page[pos+local : pos+local+4]))
	seenOv := map[int]bool{}
	for len(out) < p && ovPage > 0 {
		if seenOv[ovPage] || len(seenOv) >= maxOverflowPages {
			return nil, errors.New("SQLite overflow chain cycle or limit")
		}
		seenOv[ovPage] = true
		oStart := (ovPage - 1) * pageSize
		if oStart < 0 || oStart+usableSize > len(db) {
			return nil, errors.New("SQLite overflow page out of bounds")
		}
		ov := db[oStart : oStart+usableSize]
		ovPage = int(binary.BigEndian.Uint32(ov[0:4]))
		rem := p - len(out)
		take := usableSize - 4
		if rem < take {
			take = rem
		}
		out = append(out, ov[4:4+take]...)
	}
	if len(out) != p {
		return nil, errors.New("incomplete SQLite overflow payload")
	}
	return out, nil
}

func decodeSQLiteRecord(rec []byte) ([]any, bool) {
	hdrSizeU, n := readSQLiteVarint(rec)
	if n <= 0 || hdrSizeU > uint64(len(rec)) || hdrSizeU < uint64(n) { // #nosec G115 -- len(rec) and n are non-negative
		return nil, false
	}
	hdrSize := int(hdrSizeU) // #nosec G115 -- bounded above by len(rec)
	var serialTypes []uint64
	pos := n
	for pos < hdrSize {
		st, m := readSQLiteVarint(rec[pos:hdrSize])
		if m == 0 {
			return nil, false
		}
		serialTypes = append(serialTypes, st)
		pos += m
	}
	valPos := hdrSize
	cols := make([]any, 0, len(serialTypes))
	for _, st := range serialTypes {
		switch {
		case st == 0:
			cols = append(cols, nil)
		case st == 1:
			if valPos+1 > len(rec) {
				return nil, false
			}
			cols = append(cols, int64(int8(rec[valPos]))) // #nosec G115 -- SQLite big-endian two's-complement 8-bit integer
			valPos++
		case st == 2:
			if valPos+2 > len(rec) {
				return nil, false
			}
			cols = append(cols, int64(int16(binary.BigEndian.Uint16(rec[valPos:valPos+2])))) // #nosec G115 -- SQLite two's-complement 16-bit integer
			valPos += 2
		case st == 3:
			if valPos+3 > len(rec) {
				return nil, false
			}
			v := int32(rec[valPos])<<16 | int32(rec[valPos+1])<<8 | int32(rec[valPos+2])
			if v&0x800000 != 0 {
				v |= ^0xffffff
			}
			cols = append(cols, int64(v))
			valPos += 3
		case st == 4:
			if valPos+4 > len(rec) {
				return nil, false
			}
			cols = append(cols, int64(int32(binary.BigEndian.Uint32(rec[valPos:valPos+4])))) // #nosec G115 -- SQLite two's-complement 32-bit integer
			valPos += 4
		case st == 5:
			if valPos+6 > len(rec) {
				return nil, false
			}
			valPos += 6
			cols = append(cols, int64(0))
		case st == 6:
			if valPos+8 > len(rec) {
				return nil, false
			}
			cols = append(cols, int64(binary.BigEndian.Uint64(rec[valPos:valPos+8]))) // #nosec G115 -- SQLite two's-complement 64-bit integer
			valPos += 8
		case st == 7:
			if valPos+8 > len(rec) {
				return nil, false
			}
			valPos += 8
			cols = append(cols, float64(0))
		case st == 8:
			cols = append(cols, int64(0))
		case st == 9:
			cols = append(cols, int64(1))
		case st >= 12 && st%2 == 0:
			szU := (st - 12) / 2
			rem := len(rec) - valPos
			if rem < 0 || szU > uint64(rem) { // #nosec G115 -- rem >= 0 guarded above
				return nil, false
			}
			sz := int(szU) // #nosec G115 -- bounded above by rem
			cols = append(cols, rec[valPos:valPos+sz])
			valPos += sz
		case st >= 13 && st%2 == 1:
			szU := (st - 13) / 2
			rem := len(rec) - valPos
			if rem < 0 || szU > uint64(rem) { // #nosec G115 -- rem >= 0 guarded above
				return nil, false
			}
			sz := int(szU) // #nosec G115 -- bounded above by rem
			cols = append(cols, string(rec[valPos:valPos+sz]))
			valPos += sz
		default:
			return nil, false
		}
	}
	return cols, true
}

func readSQLiteVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 9; i++ {
		if i == 8 {
			v = (v << 8) | uint64(b[i])
			return v, 9
		}
		v = (v << 7) | uint64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}
