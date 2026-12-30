package update

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"
)

type testZipEntry struct {
	name string
	body []byte
	mode fs.FileMode
}

func buildTestZip(t *testing.T, entries []testZipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip header %q: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatalf("write zip entry %q: %v", e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func TestExtractBinaryFromZipValidLayouts(t *testing.T) {
	want := []byte("MZ-fake-lasa-binary-payload")

	t.Run("nested bin/lasa.exe with benign extras and dir", func(t *testing.T) {
		z := buildTestZip(t, []testZipEntry{
			{name: "bin/", mode: fs.ModeDir | 0o755},
			{name: "README.txt", body: []byte("hello"), mode: 0o644},
			{name: "bin/lasa.exe", body: want, mode: 0o755},
		})
		got, err := extractBinaryFromZip(z)
		if err != nil {
			t.Fatalf("extractBinaryFromZip failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("root lasa.exe with backslash subdir normalized", func(t *testing.T) {
		z := buildTestZip(t, []testZipEntry{
			{name: "lasa.exe", body: want},
		})
		got, err := extractBinaryFromZip(z)
		if err != nil {
			t.Fatalf("extractBinaryFromZip failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("directory named bin/lasa.exe/ is skipped safely", func(t *testing.T) {
		z := buildTestZip(t, []testZipEntry{
			{name: "bin/lasa.exe/", mode: fs.ModeDir | 0o755},
			{name: "lasa.exe", body: want, mode: 0o755},
		})
		got, err := extractBinaryFromZip(z)
		if err != nil {
			t.Fatalf("extractBinaryFromZip failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestExtractBinaryFromZipRejectsUnsafeAndMalformed(t *testing.T) {
	payload := []byte("MZ-payload")

	tooMany := make([]testZipEntry, 0, 258)
	for i := 0; i < 257; i++ {
		tooMany = append(tooMany, testZipEntry{name: "extra/f" + strings.Repeat("a", i%4) + string(rune('a'+i%26)) + string(rune('0'+i/26))})
	}

	cases := []struct {
		name    string
		archive []byte
		wantErr string
	}{
		{
			name:    "invalid zip stream",
			archive: []byte("not-a-zip"),
			wantErr: "open zip stream",
		},
		{
			name:    "too many entries",
			archive: buildTestZip(t, tooMany),
			wantErr: "too many entries",
		},
		{
			name: "missing lasa.exe",
			archive: buildTestZip(t, []testZipEntry{
				{name: "README.txt", body: []byte("hi")},
			}),
			wantErr: "does not contain lasa.exe",
		},
		{
			name: "duplicate lasa.exe entries",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/lasa.exe", body: payload},
				{name: "lasa.exe", body: payload},
			}),
			wantErr: "duplicate lasa.exe",
		},
		{
			name: "zero-byte lasa.exe",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/lasa.exe", body: nil},
			}),
			wantErr: "out of bounds",
		},
		{
			name: "parent traversal entry",
			archive: buildTestZip(t, []testZipEntry{
				{name: "../evil.exe", body: payload},
			}),
			wantErr: "path traversal",
		},
		{
			name: "nested traversal entry",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/../../evil.exe", body: payload},
			}),
			wantErr: "path traversal",
		},
		{
			name: "leading slash",
			archive: buildTestZip(t, []testZipEntry{
				{name: "/bin/lasa.exe", body: payload},
			}),
			wantErr: "unsafe archive entry path",
		},
		{
			name: "leading backslash",
			archive: buildTestZip(t, []testZipEntry{
				{name: `\bin\lasa.exe`, body: payload},
			}),
			wantErr: "unsafe archive entry path",
		},
		{
			name: "nul byte in name",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/lasa.exe\x00.txt", body: payload},
			}),
			wantErr: "unsafe archive entry path",
		},
		{
			name: "windows drive letter path",
			archive: buildTestZip(t, []testZipEntry{
				{name: "C:lasa.exe", body: payload},
			}),
			wantErr: "unsafe archive entry path",
		},
		{
			name: "windows alternate data stream path",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/lasa.exe:stream", body: payload},
			}),
			wantErr: "unsafe archive entry path",
		},
		{
			name: "symlink entry",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/lasa.exe", body: []byte("/usr/bin/sh"), mode: os.ModeSymlink | 0o777},
			}),
			wantErr: "symlink",
		},
		{
			name: "named pipe entry",
			archive: buildTestZip(t, []testZipEntry{
				{name: "bin/lasa.exe", body: payload, mode: os.ModeNamedPipe | 0o644},
			}),
			wantErr: "not a regular file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := extractBinaryFromZip(tc.archive)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}
