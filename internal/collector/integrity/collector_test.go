package integrity

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string][]byte
}

func (m memReader) Read(p string) ([]byte, error) {
	if v, ok := m.files[p]; ok {
		return v, nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error)           { return "", fs.ErrNotExist }
func (m memReader) Names(string, int) ([]string, bool, error) { return nil, false, fs.ErrNotExist }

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
	}

	// Custom SHA-256 baseline with 1 match and 1 mismatch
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
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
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
