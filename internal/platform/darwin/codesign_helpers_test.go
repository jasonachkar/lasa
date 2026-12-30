package darwin

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestCodeSignCryptoHelpers(t *testing.T) {
	if !isAllZero(nil) || !isAllZero([]byte{0, 0, 0}) || isAllZero([]byte{0, 1, 0}) {
		t.Error("unexpected isAllZero results")
	}

	if got := rawIntBytes([]byte{0, 0, 0x1a, 0x2b}); !bytes.Equal(got, []byte{0x1a, 0x2b}) {
		t.Errorf("rawIntBytes leading zeros = %x", got)
	}
	if got := rawIntBytes([]byte{0}); !bytes.Equal(got, []byte{0}) {
		t.Errorf("rawIntBytes single zero = %x", got)
	}

	msg := []byte("lasa-codesign-helper")
	s1 := sha1.Sum(msg)
	s256 := sha256.Sum256(msg)
	s384 := sha512.Sum384(msg)
	s512 := sha512.Sum512(msg)

	if got := digestBytes(CSHashTypeSHA1, 20, msg); !bytes.Equal(got, s1[:]) {
		t.Errorf("digestBytes(SHA1) mismatch")
	}
	if got := digestBytes(CSHashTypeSHA256, 20, msg); !bytes.Equal(got, s256[:20]) {
		t.Errorf("digestBytes(SHA256 truncated) mismatch")
	}

	oidCases := []struct {
		oid  asn1.ObjectIdentifier
		want crypto.Hash
		ok   bool
	}{
		{oidSHA256, crypto.SHA256, true},
		{oidSHA256WithRSA, crypto.SHA256, true},
		{oidECDSAWithSHA256, crypto.SHA256, true},
		{oidSHA384, crypto.SHA384, true},
		{oidSHA384WithRSA, crypto.SHA384, true},
		{oidECDSAWithSHA384, crypto.SHA384, true},
		{oidSHA512, crypto.SHA512, true},
		{oidSHA512WithRSA, crypto.SHA512, true},
		{oidECDSAWithSHA512, crypto.SHA512, true},
		{oidSHA1, crypto.SHA1, true},
		{oidSHA1WithRSA, crypto.SHA1, true},
		{oidECDSAWithSHA1, crypto.SHA1, true},
		{asn1.ObjectIdentifier{1, 2, 3}, 0, false},
	}
	for _, tc := range oidCases {
		if got, ok := cmsDigestCryptoHash(tc.oid); ok != tc.ok || got != tc.want {
			t.Errorf("cmsDigestCryptoHash(%v) = (%v, %v), want (%v, %v)", tc.oid, got, ok, tc.want, tc.ok)
		}
	}

	if got := computeHash(crypto.SHA256, msg); !bytes.Equal(got, s256[:]) {
		t.Error("computeHash(SHA256) mismatch")
	}
	if got := computeHash(crypto.SHA384, msg); !bytes.Equal(got, s384[:]) {
		t.Error("computeHash(SHA384) mismatch")
	}
	if got := computeHash(crypto.SHA512, msg); !bytes.Equal(got, s512[:]) {
		t.Error("computeHash(SHA512) mismatch")
	}
	if got := computeHash(crypto.SHA1, msg); !bytes.Equal(got, s1[:]) {
		t.Error("computeHash(SHA1) mismatch")
	}

	if certificateSubjectKeyID(nil) != nil {
		t.Error("expected nil SKI for nil cert")
	}
	wantSKI := []byte{0xaa, 0xbb, 0xcc}
	if got := certificateSubjectKeyID(&x509.Certificate{SubjectKeyId: wantSKI}); !bytes.Equal(got, wantSKI) {
		t.Errorf("SubjectKeyId = %x, want %x", got, wantSKI)
	}
	extVal, err := asn1.Marshal(wantSKI)
	if err != nil {
		t.Fatal(err)
	}
	extCert := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: oidSubjectKeyID, Value: extVal}},
	}
	if got := certificateSubjectKeyID(extCert); !bytes.Equal(got, wantSKI) {
		t.Errorf("extension SKI = %x, want %x", got, wantSKI)
	}
	if certificateSubjectKeyID(&x509.Certificate{}) != nil {
		t.Error("expected nil SKI for empty cert")
	}

	if chainTerminatesAtAppleRoot(nil) || chainTerminatesAtAppleRoot([][]*x509.Certificate{{}}) {
		t.Error("expected false for empty chains")
	}
	if chainTerminatesAtAppleRoot([][]*x509.Certificate{{{Raw: []byte("not-apple-root")}}}) {
		t.Error("expected false for non-Apple root")
	}
}
