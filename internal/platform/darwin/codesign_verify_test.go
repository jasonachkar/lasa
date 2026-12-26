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
	if !v.AllSlicesValid {
		t.Fatalf("all Mach-O architecture slices must be validated on %s, got %+v", src, v)
	}
	if v.CMSSigned && !v.CMSSignatureVerified {
		t.Fatalf("embedded CMS signature on %s must be cryptographically verified, got %+v", src, v)
	}
	if v.OnlineRevocationChecked || v.OnlineNotarizationChecked || v.NotarizationVerified || v.RevocationVerified {
		t.Fatalf("offline scan must never claim current revocation or notarization: %+v", v)
	}
	if v.NativeTrustChecked {
		t.Fatalf("CGO-free portable verifier must not claim native Security.framework trust: %+v", v)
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
	slices, err := openAllMachOSlices(f, st.Size())
	_ = f.Close()
	if err != nil || len(slices) == 0 {
		t.Fatalf("openAllMachOSlices: %v slices=%d", err, len(slices))
	}
	sliceOff := slices[0].offset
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
	if tv.CodeHashesValid || tv.AllSlicesValid {
		t.Fatalf("tampered binary MUST fail CodeHashesValid and AllSlicesValid checks, got %+v", tv)
	}
	if tv.StapledTicketVerifiedOffline {
		t.Fatalf("offline scan must never mark stapled ticket verified offline")
	}
	if isLikelyTicketHeader([]byte("contains s8ch marker mid-file")) {
		t.Fatalf("naive mid-file s8ch marker must NOT be treated as a stapled ticket")
	}
	if isLikelyTicketHeader([]byte("s8ch")) {
		t.Fatalf("truncated s8ch header must NOT be treated as a stapled ticket")
	}
	if !isLikelyTicketHeader([]byte("s8ch\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00")) {
		t.Fatalf("valid-length s8ch header should be recognized as local ticket metadata only")
	}
}
