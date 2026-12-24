package update

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- RFC 4880 v4 fingerprints are defined as SHA-1; not used for signing
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"math/big"
	"strings"
	"time"
)

// Minimal, zero-dependency RFC 4880 OpenPGP v4 verifier for LASA's pinned
// public keyring and detached release manifest signatures.
//
// Supported public-key algorithms:
//   - RSA (1, 3) with PKCS#1 v1.5
//   - Ed25519 (22, OID 1.3.6.1.4.1.11591.15.1)
// Supported hash algorithms:
//   - SHA-256 (8), SHA-384 (9), SHA-512 (10)
//
// Weak algorithms (MD5, SHA-1 data signatures, RSA < 2048 bits) are rejected.

const (
	pgpMaxPackets      = 64
	pgpMaxArmorBytes   = 256 * 1024
	pgpClockSkewFuture = 10 * time.Minute
)

// Keyring holds one pinned OpenPGP primary key and its cryptographically bound
// signing subkeys.
type Keyring struct {
	PrimaryFingerprint string
	SigningKeys        []pgpKey
}

type pgpKey struct {
	fingerprint string
	keyID       uint64
	algo        byte
	created     time.Time
	expires     time.Time // zero means no expiration
	rsaPub      *rsa.PublicKey
	edPub       ed25519.PublicKey
	rawBody     []byte
}

// VerifiedSignature records the authenticated signer details for a detached signature.
type VerifiedSignature struct {
	PrimaryFingerprint string
	SignerFingerprint  string
	CreatedAt          time.Time
}

// LoadPinnedKeyring parses an ASCII-armored OpenPGP public keyring, enforces
// that it contains exactly one primary key matching expectedPrimaryFPR, and
// cryptographically validates every signing subkey's 0x18 binding signature.
func LoadPinnedKeyring(armored, expectedPrimaryFPR string, now time.Time) (*Keyring, error) {
	expectedPrimaryFPR = strings.ToUpper(strings.TrimSpace(expectedPrimaryFPR))
	if len(expectedPrimaryFPR) != 40 {
		return nil, fmt.Errorf("invalid pinned primary fingerprint")
	}
	raw, err := decodeArmor(armored, "PGP PUBLIC KEY BLOCK")
	if err != nil {
		return nil, fmt.Errorf("decode keyring armor: %w", err)
	}
	packets, err := parsePackets(raw)
	if err != nil {
		return nil, fmt.Errorf("parse keyring packets: %w", err)
	}

	var primary *pgpKey
	var pendingSub *pgpKey
	var primaryCanSign = true
	var primaryExpires time.Time
	var subkeys []pgpKey

	for _, pkt := range packets {
		switch pkt.tag {
		case 6: // Public-Key (primary)
			if primary != nil {
				return nil, fmt.Errorf("keyring contains more than one primary key")
			}
			k, err := parsePublicKeyBody(pkt.body)
			if err != nil {
				return nil, fmt.Errorf("parse primary key: %w", err)
			}
			if k.fingerprint != expectedPrimaryFPR {
				return nil, fmt.Errorf("primary key fingerprint %s does not match pinned %s", k.fingerprint, expectedPrimaryFPR)
			}
			primary = &k
			pendingSub = nil
		case 14: // Public-Subkey
			if primary == nil {
				return nil, fmt.Errorf("subkey packet precedes primary key")
			}
			k, err := parsePublicKeyBody(pkt.body)
			if err != nil {
				// Ignore unsupported subkey algorithms (e.g., encryption subkeys)
				// rather than failing keyring load, because we only need signing keys.
				pendingSub = nil
				continue
			}
			pendingSub = &k
		case 2: // Signature
			if primary == nil {
				continue
			}
			sig, err := parseSignatureBody(pkt.body)
			if err != nil {
				continue
			}
			switch sig.sigType {
			case 0x13, 0x10, 0x11, 0x12: // User ID self-certification (may carry primary key flags/expiry)
				if sig.keyExpiration > 0 {
					exp := primary.created.Add(time.Duration(sig.keyExpiration) * time.Second)
					if primaryExpires.IsZero() || exp.After(primaryExpires) {
						primaryExpires = exp
					}
				}
				if sig.hasKeyFlags {
					primaryCanSign = (sig.keyFlags & 0x02) != 0
				}
			case 0x18: // Subkey Binding Signature
				if pendingSub == nil {
					continue
				}
				// Verify that the pinned primary key genuinely bound this subkey.
				if err := verifySubkeyBinding(*primary, *pendingSub, sig, now); err != nil {
					continue
				}
				if sig.hasKeyFlags && (sig.keyFlags&0x02) == 0 {
					// Not a signing subkey (e.g., encryption or authentication).
					continue
				}
				if sig.keyExpiration > 0 {
					pendingSub.expires = pendingSub.created.Add(time.Duration(sig.keyExpiration) * time.Second)
				}
				if !pendingSub.expires.IsZero() && now.After(pendingSub.expires) {
					continue
				}
				subkeys = append(subkeys, *pendingSub)
				pendingSub = nil
			case 0x20: // Key revocation
				if verifyKeyRevocation(*primary, sig) == nil {
					return nil, fmt.Errorf("pinned primary key %s is revoked", primary.fingerprint)
				}
			case 0x28: // Subkey revocation
				if pendingSub != nil && verifySubkeyBinding(*primary, *pendingSub, sig, now) == nil {
					// Remove if previously added.
					filtered := subkeys[:0]
					for _, sk := range subkeys {
						if sk.fingerprint != pendingSub.fingerprint {
							filtered = append(filtered, sk)
						}
					}
					subkeys = filtered
					pendingSub = nil
				}
			}
		}
	}

	if primary == nil {
		return nil, fmt.Errorf("keyring does not contain primary key %s", expectedPrimaryFPR)
	}
	primary.expires = primaryExpires

	var signing []pgpKey
	if primaryCanSign && (primary.expires.IsZero() || !now.After(primary.expires)) {
		signing = append(signing, *primary)
	}
	signing = append(signing, subkeys...)
	if len(signing) == 0 {
		return nil, fmt.Errorf("keyring %s contains no non-expired signing keys", expectedPrimaryFPR)
	}
	return &Keyring{
		PrimaryFingerprint: primary.fingerprint,
		SigningKeys:        signing,
	}, nil
}

// VerifyDetached verifies an ASCII-armored detached OpenPGP signature over data
// against the keyring at time now.
func (kr *Keyring) VerifyDetached(data []byte, armoredSig string, now time.Time) (VerifiedSignature, error) {
	if kr == nil || len(kr.SigningKeys) == 0 {
		return VerifiedSignature{}, errors.New("empty keyring")
	}
	raw, err := decodeArmor(armoredSig, "PGP SIGNATURE")
	if err != nil {
		return VerifiedSignature{}, fmt.Errorf("decode signature armor: %w", err)
	}
	packets, err := parsePackets(raw)
	if err != nil {
		return VerifiedSignature{}, fmt.Errorf("parse signature packets: %w", err)
	}
	if len(packets) == 0 {
		return VerifiedSignature{}, errors.New("signature contains no packets")
	}

	var lastErr error
	for _, pkt := range packets {
		if pkt.tag != 2 {
			continue
		}
		sig, err := parseSignatureBody(pkt.body)
		if err != nil {
			lastErr = err
			continue
		}
		if sig.sigType != 0x00 && sig.sigType != 0x01 {
			lastErr = fmt.Errorf("unexpected signature type 0x%02x", sig.sigType)
			continue
		}
		if sig.created.IsZero() {
			lastErr = errors.New("signature missing creation time")
			continue
		}
		if sig.created.After(now.Add(pgpClockSkewFuture)) {
			lastErr = fmt.Errorf("signature creation time %s is in the future", sig.created.UTC().Format(time.RFC3339))
			continue
		}
		if sig.sigExpiration > 0 {
			exp := sig.created.Add(time.Duration(sig.sigExpiration) * time.Second)
			if now.After(exp) {
				lastErr = fmt.Errorf("signature expired at %s", exp.UTC().Format(time.RFC3339))
				continue
			}
		}

		payload := data
		if sig.sigType == 0x01 {
			payload = canonicalizeText(data)
		}

		for _, key := range kr.SigningKeys {
			if !sigMatchesKey(sig, key) {
				continue
			}
			if !key.expires.IsZero() && now.After(key.expires) {
				lastErr = fmt.Errorf("signing key %s expired at %s", key.fingerprint, key.expires.UTC().Format(time.RFC3339))
				continue
			}
			if err := verifyDataSignature(key, sig, payload); err == nil {
				return VerifiedSignature{
					PrimaryFingerprint: kr.PrimaryFingerprint,
					SignerFingerprint:  key.fingerprint,
					CreatedAt:          sig.created.UTC(),
				}, nil
			} else {
				lastErr = err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no matching trusted signing key verified the signature")
	}
	return VerifiedSignature{}, lastErr
}

type pgpPacket struct {
	tag  byte
	body []byte
}

type pgpSignature struct {
	sigType       byte
	pubAlgo       byte
	hashAlgo      byte
	hashedHeader  []byte // version..hashed_subpackets_len..hashed_subpackets
	hash16        [2]byte
	created       time.Time
	sigExpiration uint32
	keyExpiration uint32
	hasKeyFlags   bool
	keyFlags      byte
	issuerFPR     string
	issuerKeyID   uint64
	hasIssuerID   bool
	sigData       []byte // RSA signature MPI bytes or Ed25519 R||S
}

func decodeArmor(armored, expectedType string) ([]byte, error) {
	if len(armored) > pgpMaxArmorBytes {
		return nil, errors.New("armored block too large")
	}
	normalized := strings.ReplaceAll(armored, "\r\n", "\n")
	header := "-----BEGIN " + expectedType + "-----"
	footer := "-----END " + expectedType + "-----"
	start := strings.Index(normalized, header)
	if start < 0 {
		return nil, fmt.Errorf("missing %s header", header)
	}
	rest := normalized[start+len(header):]
	end := strings.Index(rest, footer)
	if end < 0 {
		return nil, fmt.Errorf("missing %s footer", footer)
	}
	section := rest[:end]
	lines := strings.Split(section, "\n")

	// Skip armor headers until the blank separator line.
	i := 0
	for i < len(lines) {
		if strings.TrimSpace(lines[i]) == "" {
			i++
			break
		}
		i++
	}

	var b64 strings.Builder
	var crcLine string
	for ; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "=") {
			crcLine = line[1:]
			break
		}
		b64.WriteString(line)
	}
	decoded, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if crcLine != "" {
		expectedCRC, err := base64.StdEncoding.DecodeString(crcLine)
		if err != nil || len(expectedCRC) != 3 {
			return nil, errors.New("invalid armor CRC24")
		}
		want := uint32(expectedCRC[0])<<16 | uint32(expectedCRC[1])<<8 | uint32(expectedCRC[2])
		if crc24(decoded) != want {
			return nil, errors.New("armor CRC24 mismatch")
		}
	}
	return decoded, nil
}

func crc24(data []byte) uint32 {
	const initVal = 0xB704CE
	const poly = 0x1864CFB
	crc := uint32(initVal)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= poly
			}
		}
	}
	return crc & 0xFFFFFF
}

func parsePackets(raw []byte) ([]pgpPacket, error) {
	var packets []pgpPacket
	pos := 0
	for pos < len(raw) {
		if len(packets) >= pgpMaxPackets {
			return nil, errors.New("too many OpenPGP packets")
		}
		ptag := raw[pos]
		pos++
		if ptag&0x80 == 0 {
			return nil, errors.New("invalid OpenPGP packet header bit")
		}
		var tag byte
		var body []byte
		if ptag&0x40 != 0 {
			// New format packet header.
			tag = ptag & 0x3F
			if pos >= len(raw) {
				return nil, errors.New("truncated new-format packet length")
			}
			b0 := raw[pos]
			pos++
			var length int
			switch {
			case b0 < 192:
				length = int(b0)
			case b0 < 224:
				if pos >= len(raw) {
					return nil, errors.New("truncated two-octet packet length")
				}
				length = ((int(b0) - 192) << 8) + int(raw[pos]) + 192
				pos++
			case b0 == 255:
				if pos+4 > len(raw) {
					return nil, errors.New("truncated five-octet packet length")
				}
				length = int(binary.BigEndian.Uint32(raw[pos : pos+4]))
				pos += 4
			default:
				return nil, errors.New("partial body length packets are not supported")
			}
			if length < 0 || pos+length > len(raw) {
				return nil, errors.New("packet length exceeds input")
			}
			body = raw[pos : pos+length]
			pos += length
		} else {
			// Old format packet header.
			tag = (ptag >> 2) & 0x0F
			lenType := ptag & 0x03
			var length int
			switch lenType {
			case 0:
				if pos >= len(raw) {
					return nil, errors.New("truncated old-format 1-byte length")
				}
				length = int(raw[pos])
				pos++
			case 1:
				if pos+2 > len(raw) {
					return nil, errors.New("truncated old-format 2-byte length")
				}
				length = int(binary.BigEndian.Uint16(raw[pos : pos+2]))
				pos += 2
			case 2:
				if pos+4 > len(raw) {
					return nil, errors.New("truncated old-format 4-byte length")
				}
				length = int(binary.BigEndian.Uint32(raw[pos : pos+4]))
				pos += 4
			case 3:
				length = len(raw) - pos
			}
			if length < 0 || pos+length > len(raw) {
				return nil, errors.New("old-format packet length exceeds input")
			}
			body = raw[pos : pos+length]
			pos += length
		}
		packets = append(packets, pgpPacket{tag: tag, body: body})
	}
	return packets, nil
}

func parsePublicKeyBody(body []byte) (pgpKey, error) {
	if len(body) < 6 {
		return pgpKey{}, errors.New("truncated public key packet")
	}
	if body[0] != 4 {
		return pgpKey{}, fmt.Errorf("unsupported OpenPGP key version %d", body[0])
	}
	created := time.Unix(int64(binary.BigEndian.Uint32(body[1:5])), 0).UTC()
	algo := body[5]

	// RFC 4880 Section 12.2: v4 fingerprint is SHA-1(0x99 || uint16(len(body)) || body).
	bodyLen := len(body)
	if bodyLen < 0 || bodyLen > math.MaxUint16 {
		return pgpKey{}, errors.New("public key packet too large")
	}
	h := sha1.New() // #nosec G401 -- RFC 4880 v4 key fingerprint format
	var prefix [3]byte
	prefix[0] = 0x99
	prefix[1] = byte((bodyLen >> 8) & 0xFF)
	prefix[2] = byte(bodyLen & 0xFF)
	h.Write(prefix[:])
	h.Write(body)
	sum := h.Sum(nil)
	fpr := strings.ToUpper(hex.EncodeToString(sum))
	keyID := binary.BigEndian.Uint64(sum[12:20])

	k := pgpKey{
		fingerprint: fpr,
		keyID:       keyID,
		algo:        algo,
		created:     created,
		rawBody:     body,
	}

	rest := body[6:]
	switch algo {
	case 1, 3: // RSA (Encrypt or Sign / Sign-Only)
		nBytes, next, err := readMPI(rest)
		if err != nil {
			return pgpKey{}, fmt.Errorf("read RSA modulus: %w", err)
		}
		eBytes, _, err := readMPI(next)
		if err != nil {
			return pgpKey{}, fmt.Errorf("read RSA exponent: %w", err)
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 {
			return pgpKey{}, fmt.Errorf("RSA key too small (%d bits)", n.BitLen())
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() || eBig.Int64() < 3 || eBig.Int64() > (1<<31-1) {
			return pgpKey{}, errors.New("invalid RSA exponent")
		}
		k.rsaPub = &rsa.PublicKey{N: n, E: int(eBig.Int64())}
		return k, nil
	case 22: // EdDSA (Ed25519)
		if len(rest) < 1 {
			return pgpKey{}, errors.New("truncated EdDSA OID")
		}
		oidLen := int(rest[0])
		if 1+oidLen > len(rest) {
			return pgpKey{}, errors.New("truncated EdDSA OID bytes")
		}
		oid := rest[1 : 1+oidLen]
		// Ed25519 OID: 1.3.6.1.4.1.11591.15.1 -> 2B 06 01 04 01 DA 47 0F 01
		ed25519OID := []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
		if !bytes.Equal(oid, ed25519OID) {
			return pgpKey{}, errors.New("unsupported EdDSA curve OID")
		}
		qBytes, _, err := readMPI(rest[1+oidLen:])
		if err != nil {
			return pgpKey{}, fmt.Errorf("read Ed25519 point: %w", err)
		}
		if len(qBytes) != 33 || qBytes[0] != 0x40 {
			return pgpKey{}, errors.New("invalid Ed25519 public key encoding")
		}
		k.edPub = ed25519.PublicKey(append([]byte(nil), qBytes[1:]...))
		return k, nil
	default:
		return pgpKey{}, fmt.Errorf("unsupported public key algorithm %d", algo)
	}
}

func parseSignatureBody(body []byte) (pgpSignature, error) {
	if len(body) < 10 {
		return pgpSignature{}, errors.New("truncated signature packet")
	}
	if body[0] != 4 {
		return pgpSignature{}, fmt.Errorf("unsupported signature version %d", body[0])
	}
	sig := pgpSignature{
		sigType:  body[1],
		pubAlgo:  body[2],
		hashAlgo: body[3],
	}
	hashedLen := int(binary.BigEndian.Uint16(body[4:6]))
	pos := 6 + hashedLen
	if pos+2 > len(body) {
		return pgpSignature{}, errors.New("truncated hashed subpackets")
	}
	sig.hashedHeader = body[:pos]
	if err := parseSubpackets(body[6:pos], &sig, true); err != nil {
		return pgpSignature{}, err
	}

	unhashedLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+unhashedLen+2 > len(body) {
		return pgpSignature{}, errors.New("truncated unhashed subpackets")
	}
	if err := parseSubpackets(body[pos:pos+unhashedLen], &sig, false); err != nil {
		return pgpSignature{}, err
	}
	pos += unhashedLen

	sig.hash16[0] = body[pos]
	sig.hash16[1] = body[pos+1]
	pos += 2

	rest := body[pos:]
	switch sig.pubAlgo {
	case 1, 3: // RSA
		sBytes, _, err := readMPI(rest)
		if err != nil {
			return pgpSignature{}, fmt.Errorf("read RSA signature MPI: %w", err)
		}
		sig.sigData = sBytes
	case 22: // Ed25519
		rBytes, next, err := readMPI(rest)
		if err != nil {
			return pgpSignature{}, fmt.Errorf("read Ed25519 R MPI: %w", err)
		}
		sBytes, _, err := readMPI(next)
		if err != nil {
			return pgpSignature{}, fmt.Errorf("read Ed25519 S MPI: %w", err)
		}
		if len(rBytes) > 32 || len(sBytes) > 32 {
			return pgpSignature{}, errors.New("invalid Ed25519 signature component length")
		}
		var combined [64]byte
		copy(combined[32-len(rBytes):32], rBytes)
		copy(combined[64-len(sBytes):64], sBytes)
		sig.sigData = combined[:]
	default:
		return pgpSignature{}, fmt.Errorf("unsupported signature algorithm %d", sig.pubAlgo)
	}
	return sig, nil
}

func parseSubpackets(raw []byte, sig *pgpSignature, hashed bool) error {
	pos := 0
	for pos < len(raw) {
		b0 := raw[pos]
		pos++
		var length int
		switch {
		case b0 < 192:
			length = int(b0)
		case b0 < 255:
			if pos >= len(raw) {
				return errors.New("truncated subpacket length")
			}
			length = ((int(b0) - 192) << 8) + int(raw[pos]) + 192
			pos++
		case b0 == 255:
			if pos+4 > len(raw) {
				return errors.New("truncated 5-byte subpacket length")
			}
			length = int(binary.BigEndian.Uint32(raw[pos : pos+4]))
			pos += 4
		}
		if length < 1 || pos+length > len(raw) {
			return errors.New("invalid subpacket length")
		}
		subType := raw[pos] & 0x7F
		val := raw[pos+1 : pos+length]
		pos += length

		switch subType {
		case 2: // Signature Creation Time (must be hashed)
			if hashed && len(val) == 4 {
				sig.created = time.Unix(int64(binary.BigEndian.Uint32(val)), 0).UTC()
			}
		case 3: // Signature Expiration Time (hashed)
			if hashed && len(val) == 4 {
				sig.sigExpiration = binary.BigEndian.Uint32(val)
			}
		case 9: // Key Expiration Time (hashed)
			if hashed && len(val) == 4 {
				sig.keyExpiration = binary.BigEndian.Uint32(val)
			}
		case 16: // Issuer Key ID
			if len(val) == 8 && !sig.hasIssuerID {
				sig.issuerKeyID = binary.BigEndian.Uint64(val)
				sig.hasIssuerID = true
			}
		case 27: // Key Flags (hashed)
			if hashed && len(val) >= 1 {
				sig.hasKeyFlags = true
				sig.keyFlags = val[0]
			}
		case 33: // Issuer Fingerprint (v4 = version byte 4 + 20-byte fpr)
			if len(val) == 21 && val[0] == 4 {
				fpr := strings.ToUpper(hex.EncodeToString(val[1:]))
				if hashed || sig.issuerFPR == "" {
					sig.issuerFPR = fpr
				}
			}
		}
	}
	return nil
}

func readMPI(raw []byte) ([]byte, []byte, error) {
	if len(raw) < 2 {
		return nil, nil, errors.New("truncated MPI bit count")
	}
	bits := int(binary.BigEndian.Uint16(raw[0:2]))
	nbytes := (bits + 7) / 8
	if nbytes == 0 || 2+nbytes > len(raw) {
		return nil, nil, errors.New("invalid MPI byte length")
	}
	return raw[2 : 2+nbytes], raw[2+nbytes:], nil
}

func sigMatchesKey(sig pgpSignature, key pgpKey) bool {
	if sig.issuerFPR != "" {
		return sig.issuerFPR == key.fingerprint
	}
	if sig.hasIssuerID {
		return sig.issuerKeyID == key.keyID
	}
	return true
}

func verifySubkeyBinding(primary, sub pgpKey, sig pgpSignature, now time.Time) error {
	if !sigMatchesKey(sig, primary) {
		return errors.New("binding signature issuer mismatch")
	}
	if sig.created.IsZero() || sig.created.After(now.Add(pgpClockSkewFuture)) {
		return errors.New("invalid binding signature timestamp")
	}
	var buf bytes.Buffer
	writeKeyHashInput(&buf, primary.rawBody)
	writeKeyHashInput(&buf, sub.rawBody)
	return verifyDataSignature(primary, sig, buf.Bytes())
}

func verifyKeyRevocation(primary pgpKey, sig pgpSignature) error {
	if !sigMatchesKey(sig, primary) {
		return errors.New("revocation issuer mismatch")
	}
	var buf bytes.Buffer
	writeKeyHashInput(&buf, primary.rawBody)
	return verifyDataSignature(primary, sig, buf.Bytes())
}

func writeKeyHashInput(buf *bytes.Buffer, body []byte) {
	n := len(body)
	if n > math.MaxUint16 {
		n = math.MaxUint16
	}
	buf.WriteByte(0x99)
	buf.WriteByte(byte((n >> 8) & 0xFF))
	buf.WriteByte(byte(n & 0xFF))
	buf.Write(body[:n])
}

func verifyDataSignature(key pgpKey, sig pgpSignature, payload []byte) error {
	h, cryptoHash, err := newPGPHash(sig.hashAlgo)
	if err != nil {
		return err
	}
	headerLen := len(sig.hashedHeader)
	if headerLen < 0 || headerLen > math.MaxUint32 {
		return errors.New("hashed signature header too large")
	}
	h.Write(payload)
	h.Write(sig.hashedHeader)
	var trailer [6]byte
	trailer[0] = 0x04
	trailer[1] = 0xFF
	trailer[2] = byte((headerLen >> 24) & 0xFF)
	trailer[3] = byte((headerLen >> 16) & 0xFF)
	trailer[4] = byte((headerLen >> 8) & 0xFF)
	trailer[5] = byte(headerLen & 0xFF)
	h.Write(trailer[:])
	digest := h.Sum(nil)

	if len(digest) < 2 || digest[0] != sig.hash16[0] || digest[1] != sig.hash16[1] {
		return errors.New("signature hash prefix mismatch")
	}

	switch key.algo {
	case 1, 3:
		if key.rsaPub == nil {
			return errors.New("missing RSA public key")
		}
		kLen := (key.rsaPub.N.BitLen() + 7) / 8
		padded := sig.sigData
		if len(padded) < kLen {
			tmp := make([]byte, kLen)
			copy(tmp[kLen-len(padded):], padded)
			padded = tmp
		} else if len(padded) > kLen {
			return errors.New("oversized RSA signature")
		}
		if err := rsa.VerifyPKCS1v15(key.rsaPub, cryptoHash, digest, padded); err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}
		return nil
	case 22:
		if len(key.edPub) != ed25519.PublicKeySize || len(sig.sigData) != ed25519.SignatureSize {
			return errors.New("invalid Ed25519 key or signature length")
		}
		if !ed25519.Verify(key.edPub, digest, sig.sigData) {
			return errors.New("Ed25519 signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported key algorithm %d", key.algo)
	}
}

func newPGPHash(algo byte) (hash.Hash, crypto.Hash, error) {
	switch algo {
	case 8:
		return sha256.New(), crypto.SHA256, nil
	case 9:
		return sha512.New384(), crypto.SHA384, nil
	case 10:
		return sha512.New(), crypto.SHA512, nil
	default:
		return nil, 0, fmt.Errorf("unsupported or weak OpenPGP hash algorithm %d", algo)
	}
}

func canonicalizeText(data []byte) []byte {
	// RFC 4880 Section 5.2.1: trim trailing spaces/tabs per line, normalize EOL to CRLF.
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	var buf bytes.Buffer
	for i, line := range lines {
		line = strings.TrimRight(line, " \t")
		buf.WriteString(line)
		if i < len(lines)-1 {
			buf.WriteString("\r\n")
		}
	}
	return buf.Bytes()
}
