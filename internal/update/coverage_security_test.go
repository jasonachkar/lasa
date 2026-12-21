//go:build unix

package update

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// --- Pure-Go OpenPGP v4 packet & armor builders for deterministic offline tests ---

func pgpEncodeMPI(b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return []byte{0, 0}
	}
	bits := (len(b)-1)*8 + bitsLen8(b[0])
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out[0:2], uint16(bits))
	copy(out[2:], b)
	return out
}

func bitsLen8(x byte) int {
	n := 0
	for x > 0 {
		n++
		x >>= 1
	}
	return n
}

func pgpPacketNew(tag byte, body []byte) []byte {
	var out bytes.Buffer
	out.WriteByte(0xC0 | (tag & 0x3F))
	n := len(body)
	switch {
	case n < 192:
		out.WriteByte(byte(n))
	case n < 8384:
		v := n - 192
		out.WriteByte(byte((v>>8)&0xFF + 192))
		out.WriteByte(byte(v & 0xFF))
	default:
		out.WriteByte(255)
		_ = binary.Write(&out, binary.BigEndian, uint32(n))
	}
	out.Write(body)
	return out.Bytes()
}

func pgpArmor(blockType string, raw []byte) string {
	crc := crc24(raw)
	crcBytes := []byte{byte(crc >> 16), byte(crc >> 8), byte(crc)}
	return fmt.Sprintf("-----BEGIN %s-----\n\n%s\n=%s\n-----END %s-----\n",
		blockType,
		base64.StdEncoding.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(crcBytes),
		blockType,
	)
}

func pgpSubpacket(subType byte, val []byte) []byte {
	l := 1 + len(val)
	var out bytes.Buffer
	if l < 192 {
		out.WriteByte(byte(l))
	} else {
		v := l - 192
		out.WriteByte(byte((v>>8)&0xFF + 192))
		out.WriteByte(byte(v & 0xFF))
	}
	out.WriteByte(subType)
	out.Write(val)
	return out.Bytes()
}

func pgpEd25519KeyBody(pub ed25519.PublicKey, created time.Time) ([]byte, string, []byte) {
	var body bytes.Buffer
	body.WriteByte(4)
	_ = binary.Write(&body, binary.BigEndian, uint32(created.Unix()))
	body.WriteByte(22) // EdDSA
	oid := []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	body.WriteByte(byte(len(oid)))
	body.Write(oid)
	point := append([]byte{0x40}, pub...)
	body.Write(pgpEncodeMPI(point))
	b := body.Bytes()
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(b) >> 8), byte(len(b))})
	h.Write(b)
	sum := h.Sum(nil)
	return b, strings.ToUpper(hex.EncodeToString(sum)), sum
}

func pgpRSAKeyBody(pub *rsa.PublicKey, created time.Time) ([]byte, string, []byte) {
	var body bytes.Buffer
	body.WriteByte(4)
	_ = binary.Write(&body, binary.BigEndian, uint32(created.Unix()))
	body.WriteByte(1) // RSA
	body.Write(pgpEncodeMPI(pub.N.Bytes()))
	body.Write(pgpEncodeMPI(big.NewInt(int64(pub.E)).Bytes()))
	b := body.Bytes()
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(b) >> 8), byte(len(b))})
	h.Write(b)
	sum := h.Sum(nil)
	return b, strings.ToUpper(hex.EncodeToString(sum)), sum
}

func pgpBuildEdSigBody(priv ed25519.PrivateKey, sigType, hashAlgo byte, hashedSubs, unhashedSubs, payload []byte) []byte {
	var header bytes.Buffer
	header.Write([]byte{4, sigType, 22, hashAlgo})
	_ = binary.Write(&header, binary.BigEndian, uint16(len(hashedSubs)))
	header.Write(hashedSubs)

	h, _, err := newPGPHash(hashAlgo)
	if err != nil {
		panic(err)
	}
	h.Write(payload)
	h.Write(header.Bytes())
	hdrLen := uint32(header.Len())
	headerBytes := header.Bytes()
	var trailer [6]byte
	trailer[0] = 0x04
	trailer[1] = 0xFF
	binary.BigEndian.PutUint32(trailer[2:6], hdrLen)
	h.Write(trailer[:])
	digest := h.Sum(nil)

	sig := ed25519.Sign(priv, digest)
	var out bytes.Buffer
	out.Write(headerBytes)
	_ = binary.Write(&out, binary.BigEndian, uint16(len(unhashedSubs)))
	out.Write(unhashedSubs)
	out.Write(digest[:2])
	out.Write(pgpEncodeMPI(sig[:32]))
	out.Write(pgpEncodeMPI(sig[32:]))
	return out.Bytes()
}

func pgpBuildRSASigBody(priv *rsa.PrivateKey, sigType, hashAlgo byte, hashedSubs, unhashedSubs, payload []byte) []byte {
	var header bytes.Buffer
	header.Write([]byte{4, sigType, 1, hashAlgo})
	_ = binary.Write(&header, binary.BigEndian, uint16(len(hashedSubs)))
	header.Write(hashedSubs)

	h, ch, err := newPGPHash(hashAlgo)
	if err != nil {
		panic(err)
	}
	h.Write(payload)
	h.Write(header.Bytes())
	var trailer [6]byte
	trailer[0] = 0x04
	trailer[1] = 0xFF
	binary.BigEndian.PutUint32(trailer[2:6], uint32(header.Len()))
	h.Write(trailer[:])
	digest := h.Sum(nil)

	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, ch, digest)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	out.Write(header.Bytes())
	_ = binary.Write(&out, binary.BigEndian, uint16(len(unhashedSubs)))
	out.Write(unhashedSubs)
	out.Write(digest[:2])
	out.Write(pgpEncodeMPI(sig))
	return out.Bytes()
}

func uint32Bytes(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func TestOpenPGPRevocationCanonicalizePacketsAndAlgorithms(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	created := now.Add(-24 * time.Hour)

	pPub, pPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sPub, sPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pBody, pFPR, pFPRBytes := pgpEd25519KeyBody(pPub, created)
	sBody, sFPR, sFPRBytes := pgpEd25519KeyBody(sPub, created)

	// Helper to build binding payload for primary + subkey
	var bindPayload bytes.Buffer
	writeKeyHashInput(&bindPayload, pBody)
	writeKeyHashInput(&bindPayload, sBody)

	// 1. Keyring with primary self-cert (keyFlags=0x01 certify-only, keyExpiration),
	//    an unsupported subkey algo (skipped), an encryption subkey (keyFlags=0x0C, skipped),
	//    an expired signing subkey (skipped), and a valid signing subkey + subkey revocation!
	selfCertSubs := append(
		pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))),
		append(pgpSubpacket(9, uint32Bytes(86400*365)), pgpSubpacket(27, []byte{0x02})...)...,
	)
	selfCertSig := pgpBuildEdSigBody(pPriv, 0x13, 8, selfCertSubs, nil, nil)

	issuerFPRSub := pgpSubpacket(33, append([]byte{4}, pFPRBytes...))
	subBindSubs := bytes.Join([][]byte{
		pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))),
		pgpSubpacket(9, uint32Bytes(86400*365)),
		pgpSubpacket(27, []byte{0x02}),
		issuerFPRSub,
	}, nil)
	subBindSig := pgpBuildEdSigBody(pPriv, 0x18, 9, subBindSubs, nil, bindPayload.Bytes()) // SHA-384!

	// Encryption-only subkey binding (flag 0x04 -> ignored)
	encBindSubs := bytes.Join([][]byte{
		pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))),
		pgpSubpacket(27, []byte{0x04}),
		issuerFPRSub,
	}, nil)
	encBindSig := pgpBuildEdSigBody(pPriv, 0x18, 8, encBindSubs, nil, bindPayload.Bytes())

	// Expired subkey binding (1 second expiration -> expired at now)
	expBindSubs := bytes.Join([][]byte{
		pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))),
		pgpSubpacket(9, uint32Bytes(1)),
		pgpSubpacket(27, []byte{0x02}),
		issuerFPRSub,
	}, nil)
	expBindSig := pgpBuildEdSigBody(pPriv, 0x18, 8, expBindSubs, nil, bindPayload.Bytes())

	// Unsupported subkey packet (algo 18 = ECDH)
	unsupSubBody := []byte{4, 0, 0, 0, 1, 18, 0, 0}

	ringRaw := bytes.Join([][]byte{
		pgpPacketNew(6, pBody),
		pgpPacketNew(2, selfCertSig),
		pgpPacketNew(14, unsupSubBody),
		pgpPacketNew(14, sBody),
		pgpPacketNew(2, encBindSig),
		pgpPacketNew(14, sBody),
		pgpPacketNew(2, expBindSig),
		pgpPacketNew(14, sBody),
		pgpPacketNew(2, subBindSig),
	}, nil)
	kr, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", ringRaw), pFPR, now)
	if err != nil {
		t.Fatalf("LoadPinnedKeyring valid failed: %v", err)
	}
	if len(kr.SigningKeys) != 2 {
		t.Fatalf("expected primary + 1 signing subkey, got %d", len(kr.SigningKeys))
	}

	// 2. Detached text signature (sigType 0x01 -> exercises canonicalizeText + SHA-512 + IssuerKeyID fallback!)
	textMsg := []byte("hello world  \t\nsecond line\r\nthird  ")
	canon := canonicalizeText(textMsg)
	if string(canon) != "hello world\r\nsecond line\r\nthird" {
		t.Fatalf("unexpected canonicalizeText output: %q", string(canon))
	}
	subKeyIDSub := pgpSubpacket(16, sFPRBytes[12:20]) // unhashed Issuer Key ID only (no Issuer FPR!)
	textSigSubs := pgpSubpacket(2, uint32Bytes(uint32(created.Unix())))
	textSigBody := pgpBuildEdSigBody(sPriv, 0x01, 10, textSigSubs, subKeyIDSub, canon) // SHA-512!
	vs, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", pgpPacketNew(2, textSigBody)), now)
	if err != nil || vs.SignerFingerprint != sFPR {
		t.Fatalf("VerifyDetached text SHA-512 failed: err=%v vs=%+v", err, vs)
	}

	// 3. Detached signature edge rejections: empty keyring, missing creation time, future creation time,
	//    expired signature, wrong sigType, expired signing key, tampered payload
	if _, err := (*Keyring)(nil).VerifyDetached(textMsg, "", now); err == nil {
		t.Fatal("expected nil keyring error")
	}
	if _, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", nil), now); err == nil {
		t.Fatal("expected empty signature packets error")
	}
	futureSubs := pgpSubpacket(2, uint32Bytes(uint32(now.Add(time.Hour).Unix())))
	futureSig := pgpBuildEdSigBody(sPriv, 0x00, 8, futureSubs, nil, textMsg)
	if _, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", pgpPacketNew(2, futureSig)), now); err == nil {
		t.Fatal("expected future signature rejection")
	}
	expSigSubs := append(pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))), pgpSubpacket(3, uint32Bytes(60))...)
	expSig := pgpBuildEdSigBody(sPriv, 0x00, 8, expSigSubs, nil, textMsg)
	if _, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", pgpPacketNew(2, expSig)), now); err == nil {
		t.Fatal("expected expired signature rejection")
	}
	noTimeSig := pgpBuildEdSigBody(sPriv, 0x00, 8, nil, nil, textMsg)
	if _, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", pgpPacketNew(2, noTimeSig)), now); err == nil {
		t.Fatal("expected missing creation time rejection")
	}
	wrongTypeSig := pgpBuildEdSigBody(sPriv, 0x10, 8, textSigSubs, nil, textMsg)
	if _, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", pgpPacketNew(2, wrongTypeSig)), now); err == nil {
		t.Fatal("expected wrong sigType rejection")
	}
	// Verify with expired signing key
	if _, err := kr.VerifyDetached(textMsg, pgpArmor("PGP SIGNATURE", pgpPacketNew(2, textSigBody)), now.Add(400*24*time.Hour)); err == nil {
		t.Fatal("expected expired signing key rejection")
	}

	// 4. Primary Key Revocation (0x20) via verifyKeyRevocation!
	var revPayload bytes.Buffer
	writeKeyHashInput(&revPayload, pBody)
	revSubs := append(pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))), issuerFPRSub...)
	revSig := pgpBuildEdSigBody(pPriv, 0x20, 8, revSubs, nil, revPayload.Bytes())
	revRing := bytes.Join([][]byte{pgpPacketNew(6, pBody), pgpPacketNew(2, revSig)}, nil)
	if _, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", revRing), pFPR, now); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected primary key revocation rejection, got %v", err)
	}
	// Wrong-issuer revocation fails verifyKeyRevocation
	wrongRevSubs := append(pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))), pgpSubpacket(33, append([]byte{4}, sFPRBytes...))...)
	wrongRevSig := pgpBuildEdSigBody(sPriv, 0x20, 8, wrongRevSubs, nil, revPayload.Bytes())
	wrongRevParsed, _ := parseSignatureBody(wrongRevSig)
	primParsed, _ := parsePublicKeyBody(pBody)
	if err := verifyKeyRevocation(primParsed, wrongRevParsed); err == nil {
		t.Fatal("expected wrong-issuer revocation mismatch")
	}

	// 5. Subkey revocation (0x28) removes subkey from keyring
	subRevSig := pgpBuildEdSigBody(pPriv, 0x28, 8, subBindSubs, nil, bindPayload.Bytes())
	subRevRing := bytes.Join([][]byte{
		pgpPacketNew(6, pBody),
		pgpPacketNew(14, sBody),
		pgpPacketNew(2, subBindSig),
		pgpPacketNew(14, sBody),
		pgpPacketNew(2, subRevSig),
	}, nil)
	krSubRev, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", subRevRing), pFPR, now)
	if err != nil || len(krSubRev.SigningKeys) != 1 {
		t.Fatalf("expected subkey revocation to leave only primary, err=%v keys=%d", err, len(krSubRev.SigningKeys))
	}

	// 6. Keyring load edge errors: bad fpr len, duplicate primary, subkey before primary, no primary, all expired
	if _, err := LoadPinnedKeyring("", "short", now); err == nil {
		t.Fatal("expected bad fpr length error")
	}
	dupPrim := bytes.Join([][]byte{pgpPacketNew(6, pBody), pgpPacketNew(6, pBody)}, nil)
	if _, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", dupPrim), pFPR, now); err == nil {
		t.Fatal("expected duplicate primary error")
	}
	subFirst := bytes.Join([][]byte{pgpPacketNew(14, sBody), pgpPacketNew(6, pBody)}, nil)
	if _, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", subFirst), pFPR, now); err == nil {
		t.Fatal("expected subkey before primary error")
	}
	if _, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", pgpPacketNew(13, []byte("uid"))), pFPR, now); err == nil {
		t.Fatal("expected missing primary key error")
	}
	// Primary cannot sign (flag 0x01) + no subkeys -> no signing keys error
	noSignSubs := append(pgpSubpacket(2, uint32Bytes(uint32(created.Unix()))), pgpSubpacket(27, []byte{0x01})...)
	noSignRing := bytes.Join([][]byte{pgpPacketNew(6, pBody), pgpPacketNew(2, pgpBuildEdSigBody(pPriv, 0x13, 8, noSignSubs, nil, nil))}, nil)
	if _, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", noSignRing), pFPR, now); err == nil {
		t.Fatal("expected no signing keys error")
	}

	// 7. RSA-2048 signing/verification + RSA-1024 rejection + bad hash algo + oversized RSA sig
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rBody, rFPR, _ := pgpRSAKeyBody(&rsaKey.PublicKey, created)
	krRSA, err := LoadPinnedKeyring(pgpArmor("PGP PUBLIC KEY BLOCK", pgpPacketNew(6, rBody)), rFPR, now)
	if err != nil {
		t.Fatalf("RSA keyring load failed: %v", err)
	}
	rSigBody := pgpBuildRSASigBody(rsaKey, 0x00, 8, textSigSubs, nil, []byte("rsa-data"))
	if _, err := krRSA.VerifyDetached([]byte("rsa-data"), pgpArmor("PGP SIGNATURE", pgpPacketNew(2, rSigBody)), now); err != nil {
		t.Fatalf("RSA VerifyDetached failed: %v", err)
	}
	// Weak RSA-1024 rejected
	weakRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	wBody, _, _ := pgpRSAKeyBody(&weakRSA.PublicKey, created)
	if _, err := parsePublicKeyBody(wBody); err == nil {
		t.Fatal("expected RSA-1024 rejection")
	}
	// Weak SHA-1 hash rejected
	if _, _, err := newPGPHash(2); err == nil {
		t.Fatal("expected SHA-1 hash rejection")
	}

	// 8. decodeArmor & parsePackets & parsePublicKeyBody & parseSubpackets & readMPI edge cases
	if _, err := decodeArmor(strings.Repeat("a", pgpMaxArmorBytes+1), "PGP SIGNATURE"); err == nil {
		t.Fatal("expected oversized armor error")
	}
	if _, err := decodeArmor("no header", "PGP SIGNATURE"); err == nil {
		t.Fatal("expected missing header error")
	}
	if _, err := decodeArmor("-----BEGIN PGP SIGNATURE-----\n", "PGP SIGNATURE"); err == nil {
		t.Fatal("expected missing footer error")
	}
	if _, err := decodeArmor("-----BEGIN PGP SIGNATURE-----\n\n!!!\n-----END PGP SIGNATURE-----\n", "PGP SIGNATURE"); err == nil {
		t.Fatal("expected invalid base64 error")
	}
	if _, err := decodeArmor("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n=!!\n-----END PGP SIGNATURE-----\n", "PGP SIGNATURE"); err == nil {
		t.Fatal("expected invalid CRC24 error")
	}
	if _, err := decodeArmor("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n=AAAA\n-----END PGP SIGNATURE-----\n", "PGP SIGNATURE"); err == nil {
		t.Fatal("expected CRC24 mismatch error")
	}

	// Packet format coverage: new-format 2-byte, 5-byte, partial(rejected), old-format 0/1/2/3, >64 packets, bad high bit
	var manyPkts bytes.Buffer
	for i := 0; i <= pgpMaxPackets; i++ {
		manyPkts.Write([]byte{0xC6, 0x00})
	}
	if _, err := parsePackets(manyPkts.Bytes()); err == nil {
		t.Fatal("expected too many packets error")
	}
	if _, err := parsePackets([]byte{0x01}); err == nil {
		t.Fatal("expected invalid header bit error")
	}
	if _, err := parsePackets([]byte{0xC6}); err == nil {
		t.Fatal("expected truncated new-format len error")
	}
	if _, err := parsePackets([]byte{0xC6, 200}); err == nil {
		t.Fatal("expected truncated 2-octet len error")
	}
	if _, err := parsePackets([]byte{0xC6, 255, 0, 0}); err == nil {
		t.Fatal("expected truncated 5-octet len error")
	}
	if _, err := parsePackets([]byte{0xC6, 230, 1}); err == nil {
		t.Fatal("expected partial body length error")
	}
	if _, err := parsePackets([]byte{0xC6, 10, 1}); err == nil {
		t.Fatal("expected new-format exceeds input error")
	}
	// Valid 5-byte new-format + old-format types 0, 1, 2, 3
	validMix := bytes.Join([][]byte{
		{0xC6, 255, 0, 0, 0, 1, 0xAA},           // new 5-byte
		{0x80 | (6 << 2), 1, 0xBB},              // old 1-byte
		{0x80 | (6 << 2) | 1, 0, 1, 0xCC},       // old 2-byte
		{0x80 | (6 << 2) | 2, 0, 0, 0, 1, 0xDD}, // old 4-byte
		{0x80 | (6 << 2) | 3, 0xEE},             // old indeterminate
	}, nil)
	if pkts, err := parsePackets(validMix); err != nil || len(pkts) != 5 {
		t.Fatalf("expected 5 valid mixed packets, got len=%d err=%v", len(pkts), err)
	}
	for _, badOld := range [][]byte{
		{0x80},        // old 1-byte truncated
		{0x81, 0},     // old 2-byte truncated
		{0x82, 0, 0},  // old 4-byte truncated
		{0x80, 10, 1}, // old exceeds input
	} {
		if _, err := parsePackets(badOld); err == nil {
			t.Errorf("expected old-format packet error for %x", badOld)
		}
	}

	// parseSubpackets 2-byte & 5-byte lengths + invalid lengths
	var sigTmp pgpSignature
	bigVal := make([]byte, 200)
	sub2 := append([]byte{192, 9, 20}, bigVal...) // len = 192+9 = 201 (1 type + 200 val)
	sub5 := []byte{255, 0, 0, 0, 2, 27, 0x02}
	if err := parseSubpackets(append(sub2, sub5...), &sigTmp, true); err != nil || !sigTmp.hasKeyFlags {
		t.Fatalf("parseSubpackets 2/5-byte failed: err=%v", err)
	}
	for _, badSub := range [][]byte{{200}, {255, 0, 0}, {0}} {
		if err := parseSubpackets(badSub, &sigTmp, true); err == nil {
			t.Errorf("expected parseSubpackets error for %x", badSub)
		}
	}
	if _, _, err := readMPI([]byte{0}); err == nil {
		t.Fatal("expected readMPI truncated error")
	}
	if _, _, err := readMPI([]byte{0, 0}); err == nil {
		t.Fatal("expected readMPI zero-byte error")
	}
	if _, err := parsePublicKeyBody([]byte{3, 0, 0, 0, 0, 1}); err == nil {
		t.Fatal("expected v3 key rejection")
	}
	if _, err := parseSignatureBody([]byte{3, 0, 1, 8, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("expected v3 sig rejection")
	}
	_ = crypto.SHA256
}

func TestManifestExecDetectorAndServiceEdgeCases(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// --- Manifest validation matrix ---
	baseManifest := func() ReleaseManifest {
		exp := now.Add(24 * time.Hour)
		return ReleaseManifest{
			Schema:                ManifestSchema,
			Version:               "0.4.0",
			Channel:               "stable",
			PublishedAt:           now.Add(-time.Hour),
			ExpiresAt:             &exp,
			SourceRevision:        strings.Repeat("a", 40),
			MinimumUpdaterVersion: "0.2.0",
			ReleaseNotesURL:       "https://lasa.secureobs.com/releases/0.4.0",
			ChecksumsURL:          "https://lasa.secureobs.com/releases/SHA256SUMS",
			ChecksumsSHA256:       strings.Repeat("b", 64),
			Artifacts: []ManifestArtifact{{
				OS:           "linux",
				Arch:         "amd64",
				Format:       "tar.gz",
				URL:          "https://github.com/jasonachkar/lasa/releases/download/v0.4.0/lasa.tar.gz",
				Size:         1024,
				SHA256:       strings.Repeat("c", 64),
				BinarySHA256: strings.Repeat("d", 64),
			}},
		}
	}
	goodRaw, _ := json.Marshal(baseManifest())
	if _, err := ParseManifest(goodRaw, now, nil); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	// Trailing JSON rejected
	if _, err := ParseManifest(append(goodRaw, []byte(" {}")...), now, nil); err == nil {
		t.Fatal("expected trailing JSON rejection")
	}
	if _, err := ParseManifest(nil, now, nil); err == nil {
		t.Fatal("expected empty manifest rejection")
	}
	if _, _, err := ParseAndVerifyManifest(nil, "", nil, now, nil); err == nil {
		t.Fatal("expected empty ParseAndVerifyManifest rejection")
	}
	mutations := []func(*ReleaseManifest){
		func(m *ReleaseManifest) { m.Schema = "bad" },
		func(m *ReleaseManifest) { m.Version = "not-a-ver" },
		func(m *ReleaseManifest) { m.Channel = "nightly" },
		func(m *ReleaseManifest) { m.PublishedAt = time.Time{} },
		func(m *ReleaseManifest) { m.PublishedAt = now.Add(time.Hour) },
		func(m *ReleaseManifest) { past := now.Add(-time.Hour); m.ExpiresAt = &past },
		func(m *ReleaseManifest) { m.SourceRevision = "short" },
		func(m *ReleaseManifest) { m.MinimumUpdaterVersion = "bad" },
		func(m *ReleaseManifest) { m.ReleaseNotesURL = "http://lasa.secureobs.com/x" },
		func(m *ReleaseManifest) { m.ChecksumsURL = "https://user:pass@lasa.secureobs.com/x" },
		func(m *ReleaseManifest) { m.ChecksumsSHA256 = "zzzz" },
		func(m *ReleaseManifest) { m.Artifacts = nil },
		func(m *ReleaseManifest) { m.Artifacts[0].OS = "darwin" },
		func(m *ReleaseManifest) { m.Artifacts[0].Arch = "mips" },
		func(m *ReleaseManifest) { m.Artifacts[0].Size = 0 },
		func(m *ReleaseManifest) { m.Artifacts[0].SHA256 = "short" },
		func(m *ReleaseManifest) { m.Artifacts[0].BinarySHA256 = "short" },
		func(m *ReleaseManifest) { m.Artifacts[0].URL = "https://evil.example/a.tar.gz" },
	}
	for i, mutate := range mutations {
		m := baseManifest()
		mutate(&m)
		raw, _ := json.Marshal(m)
		if _, err := ParseManifest(raw, now, nil); err == nil {
			t.Errorf("mutation %d unexpectedly accepted", i)
		}
	}
	if err := validateTrustedURL("", nil); err == nil {
		t.Fatal("empty URL must fail")
	}
	if err := validateTrustedURL("https:///no-host", nil); err == nil {
		t.Fatal("missing host URL must fail")
	}

	// --- OSRunner & prefixSudo ---
	tmp := t.TempDir()
	scriptPath := filepath.Join(tmp, "echo-tool")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\ncat\necho err >&2\nexit $1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	osr := OSRunner{TrustedDirs: []string{tmp}}
	if dirs := (OSRunner{}).trustedDirs(); len(dirs) == 0 {
		t.Fatal("expected default trustedDirs")
	}
	if _, err := osr.LookPath(""); err == nil {
		t.Fatal("expected empty LookPath error")
	}
	if _, err := osr.LookPath("rel/path"); err == nil {
		t.Fatal("expected relative path refusal")
	}
	if _, err := osr.LookPath(filepath.Join(tmp, "missing")); err == nil {
		t.Fatal("expected missing abs LookPath error")
	}
	if p, err := osr.LookPath(scriptPath); err != nil || p != scriptPath {
		t.Fatalf("abs LookPath failed: %q %v", p, err)
	}
	if _, err := osr.LookPath("no-such-binary-xyz"); err == nil {
		t.Fatal("expected missing trusted binary error")
	}
	if _, err := osr.Run(context.Background(), "no-such-binary-xyz", nil, RunOptions{}); err == nil {
		t.Fatal("expected missing binary Run error")
	}
	if _, err := osr.Run(context.Background(), "echo-tool", []string{"bad\x00arg"}, RunOptions{}); err == nil {
		t.Fatal("expected NUL byte arg rejection")
	}
	var sout, serr bytes.Buffer
	resOK, err := osr.Run(context.Background(), "echo-tool", []string{"0"}, RunOptions{
		Privileged: true,
		Stdin:      strings.NewReader("hi\n"),
		StreamOut:  &sout,
		StreamErr:  &serr,
		ExtraEnv:   []string{"FOO=bar"},
	})
	if err != nil || resOK.ExitCode != 0 || !strings.Contains(sout.String(), "hi") || !strings.Contains(serr.String(), "err") {
		t.Fatalf("OSRunner.Run success path failed: res=%+v err=%v", resOK, err)
	}
	resFail, err := osr.Run(context.Background(), "echo-tool", []string{"7"}, RunOptions{})
	if err == nil || resFail.ExitCode != 7 {
		t.Fatalf("expected exit 7, got res=%+v err=%v", resFail, err)
	}
	// prefixSudo when sudo missing
	if _, _, err := prefixSudo(osr, 1000, "echo-tool", []string{"0"}); err == nil {
		t.Fatal("expected missing sudo error for non-root")
	}

	// --- Detector helpers: DefaultEnv, parseBrewFullName, findOtherInstalls, ParseStandaloneReceipt, Detect edge cases ---
	defEnv := DefaultEnv("0.3.0")
	if defEnv.Version != "0.3.0" || defEnv.Runner == nil {
		t.Fatalf("unexpected DefaultEnv: %+v", defEnv)
	}
	if parseBrewFullName("bad-json") != "" ||
		parseBrewFullName(`{"formulae":[{"name":"lasa","full_name":"jasonachkar/lasa/lasa"}]}`) != "jasonachkar/lasa/lasa" ||
		parseBrewFullName(`{"formulae":[{"name":"lasa","tap":"custom/tap"}]}`) != "custom/tap/lasa" ||
		parseBrewFullName(`{"formulae":[{"name":"other"}]}`) != "" {
		t.Fatal("unexpected parseBrewFullName results")
	}
	// findOtherInstalls with two distinct directories on PATH
	d1 := filepath.Join(tmp, "bin1")
	d2 := filepath.Join(tmp, "bin2")
	_ = os.MkdirAll(d1, 0o755)
	_ = os.MkdirAll(d2, 0o755)
	b1 := filepath.Join(d1, "lasa")
	b2 := filepath.Join(d2, "lasa")
	_ = os.WriteFile(b1, []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(b2, []byte("#!/bin/sh\n"), 0o755)
	others := findOtherInstalls(Env{PathEnv: ":" + d1 + ":" + d2, Stat: os.Stat, EvalSymlinks: filepath.EvalSymlinks}, b1, b1)
	if len(others) != 1 || others[0] != b2 {
		t.Fatalf("expected findOtherInstalls to find %s, got %v", b2, others)
	}
	// ParseStandaloneReceipt error cases
	for _, raw := range []string{
		"",
		`{"schema":"lasa.install/v1","method":"standalone","binary_path":"/usr/local/bin/lasa"} trailing`,
		`{"schema":"wrong","method":"standalone","binary_path":"/usr/local/bin/lasa"}`,
		`{"schema":"lasa.install/v1","method":"standalone","binary_path":"relative/lasa"}`,
		`{"schema":"lasa.install/v1","method":"standalone","binary_path":"/usr/../lasa"}`,
	} {
		if _, err := ParseStandaloneReceipt([]byte(raw)); err == nil {
			t.Errorf("expected ParseStandaloneReceipt error for %q", raw)
		}
	}
	// stripAPKPackageName without -r suffix
	if stripAPKPackageName("lasa") != "lasa" || stripAPKPackageName("lasa-0.3.0-r0") != "lasa" {
		t.Fatal("unexpected stripAPKPackageName")
	}
	// selectRPMManager variants
	if selectRPMManager(&fakeRunner{paths: map[string]string{"zypper": "/usr/bin/zypper"}}, DistroInfo{ID: "opensuse"}) != MethodRPMZypper {
		t.Fatal("expected zypper for opensuse")
	}
	if selectRPMManager(&fakeRunner{paths: map[string]string{"yum": "/usr/bin/yum"}}, DistroInfo{ID: "centos"}) != MethodRPMYUM {
		t.Fatal("expected yum fallback")
	}
	if selectRPMManager(&fakeRunner{}, DistroInfo{}) != MethodRPMDNF {
		t.Fatal("expected dnf default")
	}
	// Detect edge cases: deleted binary, snap, flatpak, non-lasa owner, multiarch dpkg
	instDel, err := Detect(context.Background(), Env{Executable: func() (string, error) { return "/usr/bin/lasa (deleted)", nil }})
	if err != nil || instDel.Method != MethodAmbiguous {
		t.Fatalf("expected ambiguous for deleted exe, got %+v %v", instDel, err)
	}
	instSnap, _ := Detect(context.Background(), Env{Executable: func() (string, error) { return "/snap/lasa/current/bin/lasa", nil }})
	if instSnap.Method != MethodSnap {
		t.Fatalf("expected MethodSnap, got %s", instSnap.Method)
	}
	instFlat, _ := Detect(context.Background(), Env{
		Executable: func() (string, error) { return "/app/bin/lasa", nil },
		Stat: func(p string) (os.FileInfo, error) {
			if p == "/.flatpak-info" {
				return os.Stat(tmp)
			}
			return nil, os.ErrNotExist
		},
	})
	if instFlat.Method != MethodFlatpak {
		t.Fatalf("expected MethodFlatpak, got %s", instFlat.Method)
	}
	// Multiarch dpkg ownership: "lasa:amd64: /usr/bin/lasa"
	maRunner := &fakeRunner{
		paths: map[string]string{"dpkg-query": "/usr/bin/dpkg-query"},
		responses: map[string]CommandResult{
			"dpkg-query -S /usr/bin/lasa": {Stdout: "lasa:amd64: /usr/bin/lasa\n", ExitCode: 0},
		},
	}
	if pkg, ok := queryDPKG(context.Background(), maRunner, []string{"/usr/bin/lasa"}); !ok || pkg != "lasa" {
		t.Fatalf("expected multiarch dpkg pkg lasa, got %q %v", pkg, ok)
	}

	// --- Service: NewService, backendFor, Check (unsupported/ambiguous/enrichment), Apply edge cases, NoticeCache ---
	prodSvc := NewService("0.3.0")
	if prodSvc == nil || prodSvc.Fetcher == nil {
		t.Fatal("NewService returned nil")
	}
	for _, m := range []Method{MethodAPT, MethodRPMDNF, MethodRPMYUM, MethodRPMZypper, MethodPacman, MethodAPK, MethodHomebrew, MethodStandalone} {
		if _, ok := prodSvc.backendFor(m); !ok {
			t.Errorf("expected backend for %s", m)
		}
	}
	if _, ok := prodSvc.backendFor(MethodUnknown); ok {
		t.Fatal("expected no backend for MethodUnknown")
	}
	for _, m := range []Method{MethodContainer, MethodSnap, MethodFlatpak, MethodSource, MethodUnknown} {
		if unsupportedNextStep(Installation{Method: m}) == "" {
			t.Errorf("empty unsupportedNextStep for %s", m)
		}
	}
	// Service.Check on MethodSnap / MethodAmbiguous / Detect error
	svcErr := &Service{Env: Env{Version: "0.3.0", Executable: func() (string, error) { return "", errors.New("no exe") }}}
	if _, err := svcErr.Check(context.Background(), CheckOptions{}); err == nil {
		t.Fatal("expected Service.Check error on Executable failure")
	}
	svcSnap := &Service{Env: Env{Version: "0.3.0", Executable: func() (string, error) { return "/snap/lasa/1/bin/lasa", nil }}}
	if cr, err := svcSnap.Check(context.Background(), CheckOptions{}); err != nil || cr.Status != StatusUnsupported {
		t.Fatalf("expected StatusUnsupported for snap, got %+v %v", cr, err)
	}
	svcAmb := &Service{Env: Env{Version: "0.3.0", Executable: func() (string, error) { return "/usr/bin/lasa (deleted)", nil }}}
	if cr, err := svcAmb.Check(context.Background(), CheckOptions{}); err != nil || cr.Status != StatusAmbiguous {
		t.Fatalf("expected StatusAmbiguous, got %+v %v", cr, err)
	}
	// Service.Apply edge cases: StatusUpToDate, StatusHeld, unsupported method, readInstalledVersion errors
	if ar, err := svcSnap.Apply(context.Background(), CheckResult{Status: StatusUpToDate, CurrentVersion: "0.3.0"}); err != nil || ar.InstalledVersion != "0.3.0" {
		t.Fatalf("expected no-op Apply for StatusUpToDate, got %+v %v", ar, err)
	}
	if _, err := svcSnap.Apply(context.Background(), CheckResult{Status: StatusHeld, Detail: "held"}); err == nil {
		t.Fatal("expected Apply error for StatusHeld")
	}
	if _, err := svcSnap.Apply(context.Background(), CheckResult{Status: StatusUpdateAvailable, Installation: Installation{Method: MethodUnknown}}); err == nil {
		t.Fatal("expected Apply error for MethodUnknown")
	}
	if _, err := svcSnap.readInstalledVersion(context.Background(), "/usr/bin/lasa"); err == nil {
		t.Fatal("expected readInstalledVersion error when Runner is nil")
	}
	if daemonRunning(Env{GOOS: "darwin"}) {
		t.Fatal("daemonRunning should be false on darwin")
	}
	// Notice cache round-trip + stale + opt-out
	cacheHome := t.TempDir()
	WriteNoticeCache("", "0.2.0", "0.3.0", now) // no-op
	WriteNoticeCache(cacheHome, "0.2.0", "0.3.0", now)
	t.Setenv("LASA_UPDATE_NOTICE", "")
	if got := ReadCachedNotice(cacheHome, "0.2.0", now); got != "" {
		t.Fatalf("expected empty notice when opt-in disabled, got %q", got)
	}
	t.Setenv("LASA_UPDATE_NOTICE", "1")
	if got := ReadCachedNotice(cacheHome, "0.2.0", now.Add(time.Hour)); !strings.Contains(got, "0.3.0") {
		t.Fatalf("expected cached notice for 0.3.0, got %q", got)
	}
	if got := ReadCachedNotice(cacheHome, "0.2.0", now.Add(10*24*time.Hour)); got != "" {
		t.Fatalf("expected expired cache to return empty, got %q", got)
	}
	if got := ReadCachedNotice(cacheHome, "0.3.0", now.Add(time.Hour)); got != "" {
		t.Fatalf("expected same-version cache to return empty, got %q", got)
	}
}

func TestPackageManagerUpdatersAndStandaloneSecurityPaths(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	statExists := func(string) (os.FileInfo, error) { return os.Stat(tmp) }
	statNone := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	// --- APT edge cases & classifyPMError ---
	if classifyPMError("op", nil) != nil {
		t.Fatal("nil error must stay nil")
	}
	for _, msg := range []string{"could not get lock", "GPG signature invalid", "permission denied", "generic err"} {
		if classifyPMError("apt", errors.New(msg)) == nil {
			t.Fatal("expected classified error")
		}
	}
	aptInst := Installation{Method: MethodAPT, Version: "0.3.0", OS: "linux", Arch: "amd64"}
	// APT Check: refresh error, policy error, (none) candidate, downgrade refused, up-to-date refreshed
	aptBadRef := aptUpdater{env: Env{EUID: 0, Stat: statExists, Runner: &fakeRunner{
		paths: map[string]string{"apt-mark": "/usr/bin/apt-mark", "apt-get": "/usr/bin/apt-get"},
		responses: map[string]CommandResult{
			"apt-mark showhold lasa": {},
		},
		errors: map[string]error{
			"/usr/bin/apt-get update -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/lasa.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any": errors.New("network fail"),
		},
	}}}
	if r, _ := aptBadRef.Check(ctx, aptInst, CheckOptions{Refresh: true}); r.Status != StatusError {
		t.Fatalf("expected APT refresh StatusError, got %+v", r)
	}
	aptDown := aptUpdater{env: Env{EUID: 1000, Stat: statExists, Runner: &fakeRunner{
		paths: map[string]string{"apt-mark": "/usr/bin/apt-mark", "apt-cache": "/usr/bin/apt-cache"},
		responses: map[string]CommandResult{
			"apt-mark showhold lasa": {},
			"apt-cache policy lasa":  {Stdout: "lasa:\n  Installed: 0.4.0\n  Candidate: 0.3.0\n"},
		},
	}}}
	if r, _ := aptDown.Check(ctx, aptInst, CheckOptions{}); r.Status != StatusUpToDate || !strings.Contains(r.Detail, "downgrade refused") {
		t.Fatalf("expected APT downgrade refused, got %+v", r)
	}
	aptNone := aptUpdater{env: Env{EUID: 0, Stat: statNone, Runner: &fakeRunner{
		paths: map[string]string{"apt-mark": "/usr/bin/apt-mark", "apt-cache": "/usr/bin/apt-cache"},
		responses: map[string]CommandResult{
			"apt-mark showhold lasa": {},
			"apt-cache policy lasa":  {Stdout: "lasa:\n  Installed: 0.3.0\n  Candidate: (none)\n"},
		},
	}}}
	if r, _ := aptNone.Check(ctx, aptInst, CheckOptions{}); r.Status != StatusUnavailable {
		t.Fatalf("expected APT StatusUnavailable, got %+v", r)
	}
	// APT Apply when held
	if err := aptNone.Apply(ctx, aptInst, CheckResult{Status: StatusHeld}); err == nil {
		t.Fatal("expected APT Apply refusal when held")
	}

	// --- RPM (DNF, YUM, Zypper) edge cases ---
	for _, tool := range []struct {
		method Method
		bin    string
	}{{MethodRPMDNF, "dnf"}, {MethodRPMYUM, "yum"}} {
		inst := Installation{Method: tool.method, Version: "0.3.0"}
		// Versionlock held
		uLock := rpmUpdater{env: Env{EUID: 0, Stat: statExists, Runner: &fakeRunner{
			paths: map[string]string{tool.bin: "/usr/bin/" + tool.bin},
			responses: map[string]CommandResult{
				tool.bin + " versionlock list": {Stdout: "0:lasa-0.3.0-1.x86_64\n"},
			},
		}}}
		if r, _ := uLock.Check(ctx, inst, CheckOptions{}); r.Status != StatusHeld {
			t.Fatalf("expected %s versionlock StatusHeld, got %+v", tool.bin, r)
		}
		// Cache miss unavailable
		repoFlag := "--repo=lasa"
		checkArgs := "--cacheonly check-update -q --repo=lasa lasa"
		if tool.bin == "yum" {
			repoFlag = "--disablerepo=* --enablerepo=lasa"
			checkArgs = "--cacheonly check-update -q --disablerepo=* --enablerepo=lasa lasa"
		}
		_ = repoFlag
		uCacheMiss := rpmUpdater{env: Env{EUID: 0, Stat: statExists, Runner: &fakeRunner{
			paths: map[string]string{tool.bin: "/usr/bin/" + tool.bin},
			responses: map[string]CommandResult{
				tool.bin + " versionlock list": {ExitCode: 1},
				tool.bin + " " + checkArgs:     {ExitCode: 1, Stderr: "Error: Cache-only enabled but no cache"},
			},
			errors: map[string]error{
				tool.bin + " " + checkArgs: errors.New("exit 1"),
			},
		}}}
		if r, _ := uCacheMiss.Check(ctx, inst, CheckOptions{}); r.Status != StatusUnavailable {
			t.Fatalf("expected %s cache miss StatusUnavailable, got %+v", tool.bin, r)
		}
		// Exit 0 up-to-date + plannedCommands (root & non-root, with & without repo)
		uUp := rpmUpdater{env: Env{EUID: 1000, Stat: statNone, Runner: &fakeRunner{
			paths: map[string]string{tool.bin: "/usr/bin/" + tool.bin},
			responses: map[string]CommandResult{
				tool.bin + " versionlock list":                 {ExitCode: 1},
				tool.bin + " --cacheonly check-update -q lasa": {ExitCode: 0},
			},
		}}}
		if r, _ := uUp.Check(ctx, inst, CheckOptions{}); r.Status != StatusUpToDate || len(r.PlannedCommands) == 0 {
			t.Fatalf("expected %s up-to-date, got %+v", tool.bin, r)
		}
		// Apply YUM & DNF success with lasa.repo
		updKey := "/usr/bin/dnf upgrade -y --refresh --repo=lasa lasa"
		if tool.bin == "yum" {
			updKey = "/usr/bin/yum update -y --disablerepo=* --enablerepo=lasa lasa"
		}
		uApply := rpmUpdater{env: Env{EUID: 0, Stat: statExists, Runner: &fakeRunner{
			paths:     map[string]string{tool.bin: "/usr/bin/" + tool.bin},
			responses: map[string]CommandResult{updKey: {}},
		}}}
		if err := uApply.Apply(ctx, inst, CheckResult{Status: StatusUpdateAvailable}); err != nil {
			t.Fatalf("%s Apply failed: %v", tool.bin, err)
		}
		if err := uApply.Apply(ctx, inst, CheckResult{Status: StatusHeld}); err == nil {
			t.Fatal("expected RPM Apply held refusal")
		}
	}
	// Zypper Check (refresh + single-repo format + up-to-date) & Apply
	zypInst := Installation{Method: MethodRPMZypper, Version: "0.3.0"}
	uZyp := rpmUpdater{env: Env{EUID: 0, Stat: statExists, Runner: &fakeRunner{
		paths: map[string]string{"zypper": "/usr/bin/zypper"},
		responses: map[string]CommandResult{
			"zypper locks": {},
			"/usr/bin/zypper --non-interactive refresh lasa":            {},
			"zypper --no-refresh list-updates -r lasa":                  {Stdout: "v | lasa | 0.3.0 | 0.4.0 | x86_64\n"},
			"/usr/bin/zypper --non-interactive update --repo lasa lasa": {},
		},
	}}}
	if r, _ := uZyp.Check(ctx, zypInst, CheckOptions{Refresh: true}); r.Status != StatusUpdateAvailable || r.AvailableVersion != "0.4.0" {
		t.Fatalf("expected Zypper 0.4.0 available, got %+v", r)
	}
	if err := uZyp.Apply(ctx, zypInst, CheckResult{Status: StatusUpdateAvailable}); err != nil {
		t.Fatalf("Zypper Apply failed: %v", err)
	}

	// --- APK edge cases ---
	apkInst := Installation{Method: MethodAPK, Version: "0.3.0"}
	uAPK := apkUpdater{env: Env{
		EUID:     0,
		ReadFile: func(string) ([]byte, error) { return []byte("lasa\n"), nil },
		Runner: &fakeRunner{
			paths: map[string]string{"apk": "/sbin/apk"},
			responses: map[string]CommandResult{
				"/sbin/apk update":       {},
				"apk policy lasa":        {Stdout: "lasa policy:\n  0.3.0-r0:\n    lib/apk/db/installed\n"},
				"/sbin/apk upgrade lasa": {},
			},
		},
	}}
	if r, _ := uAPK.Check(ctx, apkInst, CheckOptions{Refresh: true}); r.Status != StatusUpToDate {
		t.Fatalf("expected APK up-to-date, got %+v", r)
	}
	if err := uAPK.Apply(ctx, apkInst, CheckResult{Status: StatusUpdateAvailable}); err != nil {
		t.Fatalf("APK Apply failed: %v", err)
	}
	uAPKPin := apkUpdater{env: Env{ReadFile: func(string) ([]byte, error) { return []byte("lasa=0.3.0-r0\n"), nil }}}
	if r, _ := uAPKPin.Check(ctx, apkInst, CheckOptions{}); r.Status != StatusHeld {
		t.Fatalf("expected APK pinned StatusHeld, got %+v", r)
	}
	if err := uAPKPin.Apply(ctx, apkInst, CheckResult{}); err == nil {
		t.Fatal("expected APK pinned Apply error")
	}

	// --- Pacman edge cases ---
	pacInst := Installation{Method: MethodPacman, Version: "0.3.0"}
	uPacLock := pacmanUpdater{env: Env{Stat: statExists}}
	if r, _ := uPacLock.Check(ctx, pacInst, CheckOptions{}); r.Status != StatusLocked {
		t.Fatalf("expected Pacman StatusLocked, got %+v", r)
	}
	if err := uPacLock.Apply(ctx, pacInst, CheckResult{}); err == nil {
		t.Fatal("expected Pacman Apply lock error")
	}
	uPacUp := pacmanUpdater{env: Env{EUID: 1000, Stat: statNone, Runner: &fakeRunner{
		paths: map[string]string{"pacman": "/usr/bin/pacman", "sudo": "/usr/bin/sudo"},
		responses: map[string]CommandResult{
			"pacman -Si lasa": {Stdout: "Repository      : lasa\nVersion         : 0.4.0-1\n"},
			"pacman -Qu":      {Stdout: "lasa 0.3.0-1 -> 0.4.0-1\n"},
			"/usr/bin/sudo -- /usr/bin/pacman -S --needed --noconfirm lasa": {},
		},
	}}}
	if r, _ := uPacUp.Check(ctx, pacInst, CheckOptions{}); r.Status != StatusUpdateAvailable {
		t.Fatalf("expected Pacman update available, got %+v", r)
	}
	if err := uPacUp.Apply(ctx, pacInst, CheckResult{Status: StatusUpdateAvailable}); err != nil {
		t.Fatalf("Pacman Apply failed: %v", err)
	}

	// --- Homebrew edge cases ---
	brewInst := Installation{Method: MethodHomebrew, Version: "0.3.0", HomebrewFormula: "jasonachkar/lasa/lasa"}
	if r, _ := (homebrewUpdater{env: Env{EUID: 0}}).Check(ctx, brewInst, CheckOptions{}); r.Status != StatusUnsupported {
		t.Fatalf("expected Homebrew root StatusUnsupported, got %+v", r)
	}
	if err := (homebrewUpdater{env: Env{EUID: 0}}).Apply(ctx, brewInst, CheckResult{}); err == nil {
		t.Fatal("expected Homebrew root Apply refusal")
	}
	uBrew := homebrewUpdater{env: Env{EUID: 1000, Runner: &fakeRunner{
		responses: map[string]CommandResult{
			"brew update": {},
			"brew info --json=v2 jasonachkar/lasa/lasa": {Stdout: `{"formulae":[{"versions":{"stable":"0.3.0"},"pinned":false}]}`},
			"brew upgrade jasonachkar/lasa/lasa":        {},
		},
	}}}
	if r, _ := uBrew.Check(ctx, brewInst, CheckOptions{Refresh: true}); r.Status != StatusUpToDate {
		t.Fatalf("expected Homebrew up-to-date, got %+v", r)
	}
	if err := uBrew.Apply(ctx, brewInst, CheckResult{Status: StatusUpdateAvailable}); err != nil {
		t.Fatalf("Homebrew Apply failed: %v", err)
	}
	if err := uBrew.Apply(ctx, brewInst, CheckResult{Status: StatusHeld}); err == nil {
		t.Fatal("expected Homebrew pinned Apply error")
	}

	// --- Standalone security checks ---
	// 1. Unsupported OS/arch in Check
	su := standaloneUpdater{env: Env{EUID: 0}}
	if r, _ := su.Check(ctx, Installation{OS: "darwin", Arch: "arm64"}, CheckOptions{}); r.Status != StatusUnsupported {
		t.Fatalf("expected standalone darwin unsupported, got %+v", r)
	}
	// 2. targetRequiresRoot & validateTargetRegular & openValidatedTargetDir security defenses
	secDir := filepath.Join(tmp, "secbin")
	_ = os.MkdirAll(secDir, 0o755)
	exeFile := filepath.Join(secDir, "lasa")
	_ = os.WriteFile(exeFile, []byte("#!/bin/sh\n"), 0o755)
	if _, err := targetRequiresRoot(filepath.Join(secDir, "missing"), 0); err == nil {
		t.Fatal("expected missing target error")
	}
	symExe := filepath.Join(secDir, "sym-lasa")
	_ = os.Symlink(exeFile, symExe)
	if _, err := targetRequiresRoot(symExe, 0); err == nil {
		t.Fatal("expected symlink target error")
	}
	suidExe := filepath.Join(secDir, "suid-lasa")
	_ = os.WriteFile(suidExe, []byte("x"), 0o755)
	_ = os.Chmod(suidExe, 0o755|os.ModeSetuid)
	if info, serr := os.Stat(suidExe); serr == nil && info.Mode()&os.ModeSetuid != 0 {
		if _, err := targetRequiresRoot(suidExe, 0); err == nil {
			t.Fatal("expected SUID target error")
		}
	}
	if needsRoot, err := targetRequiresRoot(exeFile, 1000); err != nil || !needsRoot {
		// In Docker tests run as uid 0 so exeFile is owned by uid 0 -> needsRoot == true for euid 1000!
		if os.Geteuid() == 0 {
			t.Fatalf("expected needsRoot=true for root-owned file when euid=1000, got %v %v", needsRoot, err)
		}
	}
	// Hard-linked executable rejected by validateTargetRegular
	hardExe := filepath.Join(secDir, "hard-lasa")
	_ = os.WriteFile(hardExe, []byte("x"), 0o755)
	_ = os.Link(hardExe, filepath.Join(secDir, "hard-lasa-2"))
	if _, _, _, err := openValidatedTargetDir(hardExe, os.Geteuid()); err == nil {
		t.Fatal("expected hard-linked executable rejection")
	}
	// World-writable directory without sticky bit rejected
	wwDir := filepath.Join(tmp, "ww")
	_ = os.MkdirAll(wwDir, 0o777)
	_ = os.Chmod(wwDir, 0o777)
	wwExe := filepath.Join(wwDir, "lasa")
	_ = os.WriteFile(wwExe, []byte("x"), 0o755)
	if _, _, _, err := openValidatedTargetDir(wwExe, os.Geteuid()); err == nil {
		t.Fatal("expected world-writable dir rejection")
	}
	// Lock contention & unsafe lock file permissions
	dirFile, err := os.Open(secDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	lock1, err := acquireUpdateLock(dirFile, os.Geteuid())
	if err != nil {
		t.Fatalf("acquireUpdateLock failed: %v", err)
	}
	if _, err := acquireUpdateLock(dirFile, os.Geteuid()); err == nil {
		t.Fatal("expected second concurrent acquireUpdateLock to fail")
	}
	releaseUpdateLock(dirFile, lock1)
	releaseUpdateLock(dirFile, nil)
	// checkFreeSpace impossible demand
	if err := checkFreeSpace(dirFile, ^uint64(0)); err == nil {
		t.Fatal("expected insufficient disk space error for MaxUint64")
	}
	// extractBinaryFromTarGz edge rejections: abs path, non-reg bin/lasa, duplicate bin/lasa, missing bin/lasa, bad gzip
	if _, err := extractBinaryFromTarGz([]byte("not gzip")); err == nil {
		t.Fatal("expected bad gzip error")
	}
	absTar := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "/etc/passwd", body: []byte("x")}})
	if _, err := extractBinaryFromTarGz(absTar); err == nil {
		t.Fatal("expected abs path tar rejection")
	}
	dupTar := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", body: []byte("a")}, {name: "./bin/lasa", body: []byte("b")}})
	if _, err := extractBinaryFromTarGz(dupTar); err == nil {
		t.Fatal("expected duplicate bin/lasa rejection")
	}
	dirTar := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", typeflag: tar.TypeDir}})
	if _, err := extractBinaryFromTarGz(dirTar); err == nil {
		t.Fatal("expected directory bin/lasa rejection")
	}
	emptyTar := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "README.md", body: []byte("hi")}})
	if _, err := extractBinaryFromTarGz(emptyTar); err == nil {
		t.Fatal("expected missing bin/lasa rejection")
	}
	// verifyBinaryVersion & updateStandaloneReceipt & shortFPR
	if err := verifyBinaryVersion(ctx, nil, "/bin/lasa", "0.3.0"); err == nil {
		t.Fatal("expected nil runner error")
	}
	if err := verifyBinaryVersion(ctx, &fakeRunner{responses: map[string]CommandResult{"/bin/lasa version": {Stdout: "0.2.0\n"}}}, "/bin/lasa", "0.3.0"); err == nil {
		t.Fatal("expected version mismatch error")
	}
	recHome := t.TempDir()
	recDir := filepath.Join(recHome, ".local", "share", "lasa")
	_ = os.MkdirAll(recDir, 0o755)
	recFile := filepath.Join(recDir, "install.json")
	_ = os.WriteFile(recFile, []byte("{}\n"), 0o600)
	updateStandaloneReceipt(Env{EUID: 1000, HomeDir: recHome}, filepath.Join(recHome, ".local", "bin", "lasa"), "0.4.0", "amd64", time.Now().UTC())
	rawRec, _ := os.ReadFile(recFile)
	if !strings.Contains(string(rawRec), `"0.4.0"`) {
		t.Fatalf("expected updated standalone receipt with 0.4.0, got %s", string(rawRec))
	}
	if shortFPR("ABCD") != "ABCD" || len(shortFPR(strings.Repeat("A", 40))) != 16 {
		t.Fatal("unexpected shortFPR")
	}
	// Apply invalid target path & RequiresRoot refusal
	if err := su.Apply(ctx, Installation{ResolvedPath: "relative"}, CheckResult{}); err == nil {
		t.Fatal("expected invalid standalone path error")
	}
	if err := (standaloneUpdater{env: Env{EUID: 1000}}).Apply(ctx, Installation{ResolvedPath: "/usr/local/bin/lasa"}, CheckResult{RequiresRoot: true}); err == nil {
		t.Fatal("expected RequiresRoot error")
	}
	_ = unix.O_RDONLY
}
