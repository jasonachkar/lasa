package darwin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

var (
	oidPKCS7Data          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidSHA256Alg          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSAWithSHA256Alg = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

type cmsFixture struct {
	cms      []byte
	content  []byte
	leaf     *x509.Certificate
	leafKey  *ecdsa.PrivateKey
	decoy    *x509.Certificate
	decoyKey *ecdsa.PrivateKey
	ca       *x509.Certificate
	caPool   *x509.CertPool
}

type cmsFixtureOpts struct {
	cn            string
	eku           []x509.ExtKeyUsage
	notBefore     time.Time
	notAfter      time.Time
	sidSerial     *big.Int
	decoyFirst    bool
	signWithDecoy bool
	extraCerts    []*x509.Certificate
}

func TestCMSDoesNotTreatAppleCommonNameAsPublisher(t *testing.T) {
	fx := mustCMSFixture(t, cmsFixtureOpts{
		cn:        "Apple Root CA",
		eku:       []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		notBefore: time.Now().Add(-time.Hour),
		notAfter:  time.Now().Add(24 * time.Hour),
	})
	res := verifyCMSSignatureOffline(fx.cms, fx.content)
	if !res.sigVerified {
		t.Fatalf("fixture CMS signature should verify cryptographically: %+v", res)
	}
	if res.appleChain {
		t.Fatalf("Apple publisher status must not depend on certificate common-name text: %+v", res)
	}
}

func TestCMSExpiredCertificateIsNotTrustedAtNotBefore(t *testing.T) {
	fx := mustCMSFixture(t, cmsFixtureOpts{
		cn:        "Expired Code Signer",
		eku:       []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		notBefore: time.Now().Add(-48 * time.Hour),
		notAfter:  time.Now().Add(-24 * time.Hour),
	})
	res := verifyCMSSignature(fx.cms, fx.content, cmsVerifyOptions{Roots: fx.caPool, Now: time.Now()})
	if res.chainVerified {
		t.Fatalf("expired signer must not be trusted by evaluating validity at NotBefore: %+v", res)
	}
}

func TestCMSRequiresCodeSigningUsage(t *testing.T) {
	fx := mustCMSFixture(t, cmsFixtureOpts{
		cn:        "TLS Server Certificate",
		eku:       []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: time.Now().Add(-time.Hour),
		notAfter:  time.Now().Add(24 * time.Hour),
	})
	res := verifyCMSSignature(fx.cms, fx.content, cmsVerifyOptions{Roots: fx.caPool, Now: time.Now()})
	if res.sigVerified || res.chainVerified || res.codeSigningUsage {
		t.Fatalf("certificate without code-signing usage must not verify as a code signer: %+v", res)
	}
}

func TestCMSValidCodeSigningChainTrustedAtCurrentTime(t *testing.T) {
	fx := mustCMSFixture(t, cmsFixtureOpts{
		cn:        "Valid Code Signer",
		eku:       []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		notBefore: time.Now().Add(-time.Hour),
		notAfter:  time.Now().Add(24 * time.Hour),
	})
	res := verifyCMSSignature(fx.cms, fx.content, cmsVerifyOptions{Roots: fx.caPool, Now: time.Now()})
	if !res.sigVerified || !res.chainVerified || !res.codeSigningUsage {
		t.Fatalf("currently valid code-signing chain should verify: %+v", res)
	}
	if res.appleChain {
		t.Fatalf("non-Apple test chain must not be classified as Apple-issued: %+v", res)
	}
}

func TestCMSRejectsUnmatchedSignerCertificate(t *testing.T) {
	fx := mustCMSFixture(t, cmsFixtureOpts{
		cn:            "LASA Test Signer",
		eku:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		notBefore:     time.Now().Add(-time.Hour),
		notAfter:      time.Now().Add(24 * time.Hour),
		sidSerial:     big.NewInt(99),
		decoyFirst:    true,
		signWithDecoy: true,
	})
	res := verifyCMSSignatureOffline(fx.cms, fx.content)
	if res.sigVerified {
		t.Fatalf("missing signer certificate match must not fall back to the first supplied certificate: %+v", res)
	}
	if res.errDetail == "" {
		t.Fatal("unmatched signer must produce an explicit verification error")
	}
}

func mustCMSFixture(t *testing.T, opt cmsFixtureOpts) cmsFixture {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if opt.notBefore.IsZero() {
		opt.notBefore = now.Add(-time.Hour)
	}
	if opt.notAfter.IsZero() {
		opt.notAfter = now.Add(24 * time.Hour)
	}
	if len(opt.eku) == 0 {
		opt.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "LASA Test CA", Organization: []string{"LASA"}},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: opt.cn, Organization: []string{"LASA"}},
		NotBefore:             opt.notBefore,
		NotAfter:              opt.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           opt.eku,
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	var certDERs [][]byte
	var decoy *x509.Certificate
	var decoyKey *ecdsa.PrivateKey
	if opt.decoyFirst {
		var kerr error
		decoyKey, kerr = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			t.Fatal(kerr)
		}
		decoyTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(7),
			Subject:               pkix.Name{CommonName: "Decoy First Certificate"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			BasicConstraintsValid: true,
		}
		decoyDER, derr := x509.CreateCertificate(rand.Reader, decoyTmpl, ca, &decoyKey.PublicKey, caKey)
		if derr != nil {
			t.Fatal(derr)
		}
		decoy, derr = x509.ParseCertificate(decoyDER)
		if derr != nil {
			t.Fatal(derr)
		}
		certDERs = append(certDERs, decoyDER)
	}
	certDERs = append(certDERs, leafDER, caDER)
	for _, extra := range opt.extraCerts {
		certDERs = append(certDERs, extra.Raw)
	}

	content := []byte("lasa-code-directory-fixture")
	sidSerial := leaf.SerialNumber
	if opt.sidSerial != nil {
		sidSerial = opt.sidSerial
	}
	signerCert, signerKey := leaf, leafKey
	if opt.signWithDecoy {
		if decoy == nil || decoyKey == nil {
			t.Fatal("signWithDecoy requires a decoy certificate")
		}
		signerCert, signerKey = decoy, decoyKey
	}
	cms, err := encodeDetachedCMS(signerCert, signerKey, sidSerial, content, certDERs)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return cmsFixture{cms: cms, content: content, leaf: leaf, leafKey: leafKey, decoy: decoy, decoyKey: decoyKey, ca: ca, caPool: pool}
}

func encodeDetachedCMS(leaf *x509.Certificate, key crypto.Signer, sidSerial *big.Int, content []byte, certDERs [][]byte) ([]byte, error) {
	digest := sha256.Sum256(content)
	contentTypeAttr, err := marshalAttribute(oidContentType, mustMarshal(oidPKCS7Data))
	if err != nil {
		return nil, err
	}
	mdAttr, err := marshalAttribute(oidMessageDigest, mustMarshal(digest[:]))
	if err != nil {
		return nil, err
	}
	attrsSET, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      append(contentTypeAttr, mdAttr...),
	})
	if err != nil {
		return nil, err
	}
	hashed := sha256.Sum256(attrsSET)
	sig, err := ecdsa.SignASN1(rand.Reader, key.(*ecdsa.PrivateKey), hashed[:])
	if err != nil {
		return nil, err
	}

	serialDER, err := asn1.Marshal(sidSerial)
	if err != nil {
		return nil, err
	}
	sid, err := asn1.Marshal(struct {
		Issuer       asn1.RawValue
		SerialNumber asn1.RawValue
	}{
		Issuer:       asn1.RawValue{FullBytes: leaf.RawIssuer},
		SerialNumber: asn1.RawValue{FullBytes: serialDER},
	})
	if err != nil {
		return nil, err
	}

	digestAlg, err := asn1.Marshal(asn1AlgorithmIdentifier{Algorithm: oidSHA256Alg})
	if err != nil {
		return nil, err
	}
	sigAlg, err := asn1.Marshal(asn1AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256Alg})
	if err != nil {
		return nil, err
	}
	signedAttrs := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrsSET[2:]}
	// attrsSET is a SET; strip the SET tag/length so the implicit [0] carries the same contents.
	_, rest, err := readASN1Header(attrsSET)
	if err != nil {
		return nil, err
	}
	signedAttrs.Bytes = rest
	signedAttrsDER, err := asn1.Marshal(signedAttrs)
	if err != nil {
		return nil, err
	}
	sigDER, err := asn1.Marshal(sig)
	if err != nil {
		return nil, err
	}
	signerInfo, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes: concat(
			mustMarshal(1),
			sid,
			digestAlg,
			signedAttrsDER,
			sigAlg,
			sigDER,
		),
	})
	if err != nil {
		return nil, err
	}

	var certBytes []byte
	for _, der := range certDERs {
		certBytes = append(certBytes, der...)
	}
	certsField, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certBytes})
	if err != nil {
		return nil, err
	}
	digestAlgs, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: digestAlg})
	if err != nil {
		return nil, err
	}
	encap, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
	}{ContentType: oidPKCS7Data})
	if err != nil {
		return nil, err
	}
	signerInfos, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: signerInfo})
	if err != nil {
		return nil, err
	}
	signedData, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes: concat(
			mustMarshal(1),
			digestAlgs,
			encap,
			certsField,
			signerInfos,
		),
	})
	if err != nil {
		return nil, err
	}
	contentWrap, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedData})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      concat(mustMarshal(oidPKCS7SignedData), contentWrap),
	})
}

func marshalAttribute(oid asn1.ObjectIdentifier, valueDER []byte) ([]byte, error) {
	set, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: valueDER})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      concat(mustMarshal(oid), set),
	})
}

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func readASN1Header(der []byte) (headerLen int, rest []byte, err error) {
	if len(der) < 2 {
		return 0, nil, asn1.SyntaxError{Msg: "short DER"}
	}
	n := int(der[1])
	off := 2
	if der[1]&0x80 != 0 {
		lenBytes := int(der[1] & 0x7f)
		if len(der) < 2+lenBytes {
			return 0, nil, asn1.SyntaxError{Msg: "truncated DER length"}
		}
		n = 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(der[2+i])
		}
		off = 2 + lenBytes
	}
	if off+n > len(der) {
		return 0, nil, asn1.SyntaxError{Msg: "DER length overflow"}
	}
	return off, der[off : off+n], nil
}

func TestCMSRejectsMismatchedMessageDigestWithCDHashFallback(t *testing.T) {
	fx := mustCMSFixture(t, cmsFixtureOpts{
		cn:        "LASA Conflicting Digest Signer",
		eku:       []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		notBefore: time.Now().Add(-time.Hour),
		notAfter:  time.Now().Add(24 * time.Hour),
	})
	digest := sha256.Sum256(fx.content)
	badDigest := sha256.Sum256([]byte("other-code-directory"))

	contentTypeAttr, err := marshalAttribute(oidContentType, mustMarshal(oidPKCS7Data))
	if err != nil {
		t.Fatal(err)
	}
	badMDAttr, err := marshalAttribute(oidMessageDigest, mustMarshal(badDigest[:]))
	if err != nil {
		t.Fatal(err)
	}
	cdHashAttr, err := marshalAttribute(oidAppleCDHashAttr, mustMarshal(digest[:20]))
	if err != nil {
		t.Fatal(err)
	}
	attrsSET, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      concat(contentTypeAttr, badMDAttr, cdHashAttr),
	})
	if err != nil {
		t.Fatal(err)
	}
	hashed := sha256.Sum256(attrsSET)
	sig, err := ecdsa.SignASN1(rand.Reader, fx.leafKey, hashed[:])
	if err != nil {
		t.Fatal(err)
	}
	serialDER := mustMarshal(fx.leaf.SerialNumber)
	sid := mustMarshal(struct {
		Issuer       asn1.RawValue
		SerialNumber asn1.RawValue
	}{
		Issuer:       asn1.RawValue{FullBytes: fx.leaf.RawIssuer},
		SerialNumber: asn1.RawValue{FullBytes: serialDER},
	})
	digestAlg := mustMarshal(asn1AlgorithmIdentifier{Algorithm: oidSHA256Alg})
	sigAlg := mustMarshal(asn1AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256Alg})
	_, rest, err := readASN1Header(attrsSET)
	if err != nil {
		t.Fatal(err)
	}
	signedAttrsDER := mustMarshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: rest})
	signerInfo := mustMarshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      concat(mustMarshal(1), sid, digestAlg, signedAttrsDER, sigAlg, mustMarshal(sig)),
	})
	certsField := mustMarshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: concat(fx.leaf.Raw, fx.ca.Raw)})
	digestAlgs := mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: digestAlg})
	encap := mustMarshal(struct{ ContentType asn1.ObjectIdentifier }{ContentType: oidPKCS7Data})
	signerInfos := mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: signerInfo})
	signedData := mustMarshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      concat(mustMarshal(1), digestAlgs, encap, certsField, signerInfos),
	})
	cms := mustMarshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      concat(mustMarshal(oidPKCS7SignedData), mustMarshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedData})),
	})

	res := verifyCMSSignature(cms, fx.content, cmsVerifyOptions{Roots: fx.caPool, Now: time.Now()})
	if res.sigVerified {
		t.Fatalf("conflicting/mismatched messageDigest must fail closed even when cdhash attr matches: %+v", res)
	}
}
