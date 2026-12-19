//go:build linux

package rpmdb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const (
	// RPM NDB format constants (upstream rpm/lib/backend/ndb/rpmpkg.c).
	ndbHeaderMagic  = 0x506d7052 // "RpmP" (little-endian)
	ndbSlotMagic    = 0x746f6c53 // "Slot" (little-endian)
	ndbBlobStartMag = 0x53626c42 // "BlbS" (little-endian)
	ndbBlobEndMag   = 0x45626c42 // "BlbE" (little-endian)
	ndbVersion0     = 0

	ndbSlotPageBytes = 4096
	ndbSlotSize      = 16
	ndbBlockSize     = 16
	ndbHeaderSize    = 32
	ndbBlobHeadSize  = 16
	ndbBlobTailSize  = 12
	ndbMaxSlotPages  = 4096 // up to ~1M slots max
	ndbMaxPackages   = 65536
	ndbMaxBlobBytes  = 16 << 20
)

// ReadNDB reads /usr/lib/sysimage/rpm/Packages.db or /var/lib/rpm/Packages.db
// beneath rootPath (using openat2 regular-file verification) or root Reader.
// Returns (nil, "", nil) if no Packages.db exists.
func ReadNDB(rootPath string, root linux.Reader) ([]byte, string, error) {
	var readErr error
	for _, cand := range []string{"usr/lib/sysimage/rpm/Packages.db", "var/lib/rpm/Packages.db"} {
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
				return nil, "", errors.New("rpm NDB Packages.db exceeds 128 MiB read budget")
			}
			return data, "/" + cand, nil
		}
		if root != nil {
			raw, err := root.Read(cand)
			if err == nil {
				if int64(len(raw)) > MaxDBBytes {
					return nil, "", errors.New("rpm NDB Packages.db exceeds 128 MiB read budget")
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

// ReadRPMDB locates and reads a supported native RPM database (SQLite or NDB)
// strictly read-only without executing subprocesses.
// Returns (data, format ["sqlite"|"ndb"], path, err).
func ReadRPMDB(rootPath string, root linux.Reader) ([]byte, string, string, error) {
	data, path, err := ReadSQLiteDB(rootPath, root)
	if path != "" {
		return data, "sqlite", path, nil
	}
	sqliteErr := err
	data, path, err = ReadNDB(rootPath, root)
	if path != "" {
		return data, "ndb", path, nil
	}
	if err != nil {
		return nil, "", "", err
	}
	return nil, "", "", sqliteErr
}

// ExtractHeaderBlobs dispatches to the appropriate pure-Go RPM database reader.
func ExtractHeaderBlobs(ctx context.Context, format string, db []byte) ([][]byte, error) {
	switch format {
	case "sqlite":
		return ExtractSQLiteHeaderBlobs(ctx, db)
	case "ndb":
		return ExtractNDBHeaderBlobs(ctx, db)
	default:
		return nil, fmt.Errorf("unsupported rpmdb format %q", format)
	}
}

// ExtractNDBHeaderBlobs parses an RPM NDB Packages.db image strictly read-only
// and returns the raw RPM v3 header blobs for all active slots. Every blob's
// header magic, package index, bounds, end magic, and Adler-32 checksum are
// verified so truncated or corrupted databases fail closed.
func ExtractNDBHeaderBlobs(ctx context.Context, db []byte) ([][]byte, error) {
	if len(db) < ndbHeaderSize {
		return nil, errors.New("RPM NDB database truncated before header")
	}
	magic := binary.LittleEndian.Uint32(db[0:4])
	if magic != ndbHeaderMagic {
		return nil, fmt.Errorf("invalid RPM NDB header magic 0x%08x", magic)
	}
	version := binary.LittleEndian.Uint32(db[4:8])
	if version != ndbVersion0 {
		return nil, fmt.Errorf("unsupported RPM NDB version %d", version)
	}
	slotPages := binary.LittleEndian.Uint32(db[12:16])
	if slotPages == 0 || slotPages > ndbMaxSlotPages {
		return nil, fmt.Errorf("RPM NDB slotnpages %d out of bounds", slotPages)
	}
	slotTableEnd := uint64(slotPages) * ndbSlotPageBytes
	if slotTableEnd > uint64(len(db)) {
		return nil, fmt.Errorf("RPM NDB slot table (%d bytes) exceeds file size (%d bytes)", slotTableEnd, len(db))
	}

	seenPkg := make(map[uint32]bool)
	var blobs [][]byte

	for off := uint64(ndbHeaderSize); off+ndbSlotSize <= slotTableEnd; off += ndbSlotSize {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		slotMagic := binary.LittleEndian.Uint32(db[off : off+4])
		if slotMagic != ndbSlotMagic {
			return nil, fmt.Errorf("invalid RPM NDB slot magic 0x%08x at offset %d", slotMagic, off)
		}
		pkgIdx := binary.LittleEndian.Uint32(db[off+4 : off+8])
		blkOff := binary.LittleEndian.Uint32(db[off+8 : off+12])
		blkCnt := binary.LittleEndian.Uint32(db[off+12 : off+16])
		if pkgIdx == 0 {
			continue // empty slot
		}
		if seenPkg[pkgIdx] {
			return nil, fmt.Errorf("duplicate RPM NDB pkgidx %d", pkgIdx)
		}
		seenPkg[pkgIdx] = true
		if len(blobs) >= ndbMaxPackages {
			return nil, fmt.Errorf("RPM NDB package count exceeds safety cap %d", ndbMaxPackages)
		}
		if blkCnt == 0 {
			return nil, fmt.Errorf("RPM NDB slot pkgidx=%d has zero block count", pkgIdx)
		}
		blobOff := uint64(blkOff) * ndbBlockSize
		blobSpan := uint64(blkCnt) * ndbBlockSize
		if blobOff < slotTableEnd || blobSpan > uint64(len(db)) || blobOff > uint64(len(db))-blobSpan {
			return nil, fmt.Errorf("RPM NDB blob for pkgidx=%d out of bounds (off=%d span=%d size=%d)", pkgIdx, blobOff, blobSpan, len(db))
		}
		if blobSpan < ndbBlobHeadSize+ndbBlobTailSize {
			return nil, fmt.Errorf("RPM NDB blob span %d too small for pkgidx=%d", blobSpan, pkgIdx)
		}

		bMagic := binary.LittleEndian.Uint32(db[blobOff : blobOff+4])
		if bMagic != ndbBlobStartMag {
			return nil, fmt.Errorf("invalid RPM NDB blob start magic 0x%08x for pkgidx=%d", bMagic, pkgIdx)
		}
		bPkgIdx := binary.LittleEndian.Uint32(db[blobOff+4 : blobOff+8])
		if bPkgIdx != pkgIdx {
			return nil, fmt.Errorf("RPM NDB blob pkgidx %d mismatches slot pkgidx %d", bPkgIdx, pkgIdx)
		}
		blobLen := uint64(binary.LittleEndian.Uint32(db[blobOff+12 : blobOff+16]))
		if blobLen == 0 || blobLen > ndbMaxBlobBytes {
			return nil, fmt.Errorf("RPM NDB bloblen %d out of bounds for pkgidx=%d", blobLen, pkgIdx)
		}
		wantBlkCnt := (ndbBlobHeadSize + blobLen + ndbBlobTailSize + ndbBlockSize - 1) / ndbBlockSize
		if uint64(blkCnt) != wantBlkCnt {
			return nil, fmt.Errorf("RPM NDB blob blkcnt %d mismatches expected %d for pkgidx=%d (bloblen=%d)", blkCnt, wantBlkCnt, pkgIdx, blobLen)
		}
		payloadStart := blobOff + ndbBlobHeadSize
		payloadEnd := payloadStart + blobLen
		// Upstream rpmpkg.c places the 12-byte trailer at the end of the
		// 16-byte-aligned block span (with 0..15 zero padding bytes after the
		// payload) and computes Adler-32 over header + payload + padding.
		tailStart := blobOff + blobSpan - ndbBlobTailSize
		if payloadEnd > tailStart {
			return nil, fmt.Errorf("RPM NDB blob payload+trailer (%d) exceeds block span (%d) for pkgidx=%d", blobLen+ndbBlobHeadSize+ndbBlobTailSize, blobSpan, pkgIdx)
		}

		payload := db[payloadStart:payloadEnd]
		wantAdler := binary.LittleEndian.Uint32(db[tailStart : tailStart+4])
		tailLen := uint64(binary.LittleEndian.Uint32(db[tailStart+4 : tailStart+8]))
		tailMagic := binary.LittleEndian.Uint32(db[tailStart+8 : tailStart+12])
		if tailMagic != ndbBlobEndMag {
			return nil, fmt.Errorf("invalid RPM NDB blob end magic 0x%08x for pkgidx=%d", tailMagic, pkgIdx)
		}
		if tailLen != blobLen {
			return nil, fmt.Errorf("RPM NDB blob trailer length %d mismatches header length %d for pkgidx=%d", tailLen, blobLen, pkgIdx)
		}
		if gotAdler := adler32.Checksum(db[blobOff:tailStart]); gotAdler != wantAdler {
			return nil, fmt.Errorf("RPM NDB blob adler32 mismatch for pkgidx=%d (want 0x%08x got 0x%08x)", pkgIdx, wantAdler, gotAdler)
		}

		cp := make([]byte, len(payload))
		copy(cp, payload)
		blobs = append(blobs, cp)
	}
	return blobs, nil
}
