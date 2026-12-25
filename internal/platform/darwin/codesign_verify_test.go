//go:build darwin

package darwin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyMachOSignatureRealAndTampered(t *testing.T) {
	src := "/usr/bin/true"
	if _, err := os.Stat(src); err != nil {
		t.Skipf("%s not present: %v", src, err)
	}
	v, err := VerifyMachOSignature(src, "")
	if err != nil {
		t.Fatalf("VerifyMachOSignature(%s) failed: %v", src, err)
	}
	if !v.SignaturePresent || !v.CodeHashesValid || v.CodeHashesChecked == 0 {
		t.Fatalf("expected valid signature on %s, got %+v", src, v)
	}
	if v.OnlineRevocationChecked || v.OnlineNotarizationChecked {
		t.Fatalf("offline scan must never perform online revocation/notarization checks: %+v", v)
	}

	// Tamper a single executable byte inside the primary Mach-O slice — CodeHashesValid MUST turn false.
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	f, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	st, _ := f.Stat()
	sliceOff, _, _, err := openPrimaryMachOSlice(f, st.Size())
	_ = f.Close()
	if err != nil {
		t.Fatalf("openPrimaryMachOSlice: %v", err)
	}
	tamperAt := int(sliceOff) + 512
	if tamperAt >= len(raw) {
		t.Fatalf("unexpectedly small binary %d", len(raw))
	}
	raw[tamperAt] ^= 0xff
	tmp := filepath.Join(t.TempDir(), "tampered-true")
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		t.Fatalf("write tampered copy: %v", err)
	}
	tv, err := VerifyMachOSignature(tmp, "")
	if err != nil {
		t.Fatalf("verify tampered copy failed: %v", err)
	}
	if tv.CodeHashesValid {
		t.Fatalf("tampered binary MUST fail CodeHashesValid check, got %+v", tv)
	}
}
