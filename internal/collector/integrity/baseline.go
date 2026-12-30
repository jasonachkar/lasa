//go:build linux

package integrity

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BaselineFile represents a user-supplied file integrity baseline passed via
// --integrity-baseline. Supports both the legacy map format {"files": {"/path": "<sha256>"}}
// and the versioned format {"schema": "lasa.integrity-baseline/v1", "algorithm": "sha256", "files": {...}}.
type BaselineFile struct {
	Schema    string            `json:"schema,omitempty"`
	Algorithm string            `json:"algorithm,omitempty"`
	Signed    bool              `json:"signed,omitempty"`
	Files     map[string]string `json:"files"`
}

// verifyCustomBaseline enforces strict manifest size, schema, duplicate-key,
// non-empty, algorithm, and canonical-path validation before running bounded
// streaming TOCTOU-checked verification.
func verifyCustomBaseline(ctx context.Context, manifestPath string, verifier FileVerifier, maxEntries int) VerifySummary {
	sum := VerifySummary{
		Provider:  "custom-baseline",
		Algorithm: "sha256",
		TrustNote: "unsigned customer-supplied integrity manifest (no independent cryptographic signature verified)",
	}

	raw, err := readRegularBounded(manifestPath, MaxManifestBytes)
	if err != nil {
		sum.Error = fmt.Sprintf("read integrity baseline: %v", err)
		return sum
	}

	// Reject duplicate keys in the "files" JSON object before standard json.Unmarshal silently overwrites them!
	if err := rejectDuplicateFileKeys(raw); err != nil {
		sum.Error = fmt.Sprintf("invalid integrity baseline: %v", err)
		return sum
	}

	var bf BaselineFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bf); err != nil {
		sum.Error = fmt.Sprintf("decode integrity baseline: %v", err)
		return sum
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		sum.Error = "decode integrity baseline: trailing JSON content"
		return sum
	}
	if bf.Schema != "" && bf.Schema != "lasa.integrity-baseline/v1" {
		sum.Error = fmt.Sprintf("unsupported baseline schema %q", bf.Schema)
		return sum
	}
	alg := strings.ToLower(strings.TrimSpace(bf.Algorithm))
	if alg == "" {
		alg = "sha256"
	}
	if alg != "sha256" && alg != "sha512" {
		sum.Error = fmt.Sprintf("unsupported custom baseline algorithm %q (require sha256 or sha512)", alg)
		return sum
	}
	sum.Algorithm = alg

	if len(bf.Files) == 0 {
		sum.Error = "integrity baseline manifest contains zero file entries"
		return sum
	}

	wantHexLen := expectedHexLen(alg)
	keys := make([]string, 0, len(bf.Files))
	for k := range bf.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	canonicalSeen := map[string]bool{}
	var exps []FileExpectation
	for _, absPath := range keys {
		cleaned := filepath.Clean(absPath)
		if !filepath.IsAbs(absPath) || cleaned != absPath || strings.Contains(absPath, "..") || absPath == "/" {
			sum.InvalidEntries = append(sum.InvalidEntries, absPath+"(invalid path)")
			continue
		}
		if canonicalSeen[cleaned] {
			sum.InvalidEntries = append(sum.InvalidEntries, absPath+"(duplicate path)")
			continue
		}
		canonicalSeen[cleaned] = true
		digest := strings.ToLower(strings.TrimSpace(bf.Files[absPath]))
		if len(digest) != wantHexLen {
			sum.InvalidEntries = append(sum.InvalidEntries, absPath+"(invalid digest length)")
			continue
		}
		if _, herr := hex.DecodeString(digest); herr != nil {
			sum.InvalidEntries = append(sum.InvalidEntries, absPath+"(invalid hex digest)")
			continue
		}
		exps = append(exps, FileExpectation{
			Path:      cleaned,
			Algorithm: alg,
			DigestHex: digest,
		})
	}

	budget := newBudget(maxEntries)
	for _, exp := range exps {
		out := verifier.Verify(ctx, exp, budget)
		applyOutcome(&sum, out)
		if out.Status == "cancelled" {
			break
		}
	}
	finalizeSummary(&sum)
	return sum
}

func readRegularBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- explicitly supplied by user via --integrity-baseline
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("manifest path must be a regular file")
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("manifest size %d exceeds %d-byte limit", fi.Size(), maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("manifest exceeds %d-byte limit", maxBytes)
	}
	return raw, nil
}

// rejectDuplicateFileKeys scans JSON tokens to reject duplicate keys inside the
// top-level "files" map (which encoding/json otherwise silently deduplicates).
func rejectDuplicateFileKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("manifest must be a JSON object")
	}
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kTok.(string)
		if !ok {
			return errors.New("expected string key")
		}
		if key != "files" {
			var skip any
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		openTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := openTok.(json.Delim); !ok || d != '{' {
			return errors.New("files field must be a JSON object")
		}
		seen := map[string]bool{}
		for dec.More() {
			fkTok, err := dec.Token()
			if err != nil {
				return err
			}
			fk, ok := fkTok.(string)
			if !ok {
				return errors.New("expected string path key in files")
			}
			if seen[fk] {
				return fmt.Errorf("duplicate file entry %q in manifest", fk)
			}
			seen[fk] = true
			var val string
			if err := dec.Decode(&val); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
