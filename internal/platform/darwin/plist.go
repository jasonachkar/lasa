// Package darwin provides read-only, offline-safe, pure-Go macOS data parsers
// (Apple XML and binary bplist00 plists, Mach-O / Fat binaries and embedded
// CodeSignature blobs) and native Darwin host inspection primitives.
package darwin

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	// MaxPlistBytes caps the raw input size accepted by ParsePlist.
	MaxPlistBytes = 8 << 20 // 8 MiB
	// MaxPlistObjects caps the total number of objects in a single plist.
	MaxPlistObjects = 65536
	// MaxPlistDepth caps container nesting depth to prevent stack exhaustion.
	MaxPlistDepth = 64

	maxBplistDecodedNodes = MaxPlistObjects * 4
)

// appleEpoch is 2001-01-01T00:00:00Z, the reference epoch for binary plist dates.
var appleEpoch = time.Date(2001, time.January, 1, 0, 0, 0, 0, time.UTC)

// PlistUID represents a binary plist UID object (type marker 0x8n).
type PlistUID uint64

// ParsePlist parses either an Apple binary property list (bplist00) or an
// Apple XML property list into native Go values:
// map[string]any, []any, string, int64, float64, bool, time.Time, []byte, PlistUID, or nil.
func ParsePlist(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, errors.New("empty plist input")
	}
	if len(data) > MaxPlistBytes {
		return nil, fmt.Errorf("plist exceeds %d-byte limit", MaxPlistBytes)
	}
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinaryPlist(data)
	}
	trimmed := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		return parseXMLPlist(trimmed)
	}
	return nil, errors.New("unsupported plist format: expected bplist00 or XML plist")
}

// ParsePlistDict parses a plist and asserts that its root object is a dictionary.
func ParsePlistDict(data []byte) (map[string]any, error) {
	v, err := ParsePlist(data)
	if err != nil {
		return nil, err
	}
	dict, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("plist root is %T, expected dict", v)
	}
	return dict, nil
}

// PlistBool retrieves a boolean value from a parsed plist dictionary.
func PlistBool(dict map[string]any, key string) (bool, bool) {
	if dict == nil {
		return false, false
	}
	v, ok := dict[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// PlistInt retrieves an integer value from a parsed plist dictionary.
func PlistInt(dict map[string]any, key string) (int64, bool) {
	if dict == nil {
		return 0, false
	}
	v, ok := dict[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case uint64:
		if n <= math.MaxInt64 {
			return int64(n), true
		}
		return 0, false
	case PlistUID:
		u := uint64(n)
		if u <= math.MaxInt64 {
			return int64(u), true
		}
		return 0, false
	default:
		return 0, false
	}
}

// PlistString retrieves a string value from a parsed plist dictionary.
func PlistString(dict map[string]any, key string) (string, bool) {
	if dict == nil {
		return "", false
	}
	v, ok := dict[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// PlistStringSlice retrieves a slice of strings from a parsed plist dictionary.
// Returns (nil, false) if the key is absent, not an array, or contains non-string elements.
func PlistStringSlice(dict map[string]any, key string) ([]string, bool) {
	if dict == nil {
		return nil, false
	}
	v, ok := dict[key]
	if !ok {
		return nil, false
	}
	switch arr := v.(type) {
	case []string:
		out := make([]string, len(arr))
		copy(out, arr)
		return out, true
	case []any:
		out := make([]string, len(arr))
		for i, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

// PlistDict retrieves a nested dictionary from a parsed plist dictionary.
func PlistDict(dict map[string]any, key string) (map[string]any, bool) {
	if dict == nil {
		return nil, false
	}
	v, ok := dict[key]
	if !ok {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

// --- Binary Plist (bplist00) parser ---

type bplistDecoder struct {
	data              []byte
	offsetTableOffset uint64
	objectRefSize     uint64
	offsets           []uint64
	visiting          []bool
	decodedNodes      int
}

func parseBinaryPlist(data []byte) (any, error) {
	if len(data) < 40 {
		return nil, errors.New("bplist00 too short for header and trailer")
	}
	trailerOffset := len(data) - 32
	if trailerOffset < 0 {
		return nil, errors.New("bplist00 too short for header and trailer")
	}
	trailerStart := uint64(trailerOffset)
	trailer := data[trailerStart:]

	offsetIntSize := uint64(trailer[6])
	objectRefSize := uint64(trailer[7])
	if !validBplistIntSize(offsetIntSize) {
		return nil, fmt.Errorf("invalid bplist offset int size %d", offsetIntSize)
	}
	if !validBplistIntSize(objectRefSize) {
		return nil, fmt.Errorf("invalid bplist object ref size %d", objectRefSize)
	}

	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if numObjects == 0 || numObjects > MaxPlistObjects {
		return nil, fmt.Errorf("bplist object count %d out of bounds (1..%d)", numObjects, MaxPlistObjects)
	}
	if topObject >= numObjects {
		return nil, fmt.Errorf("bplist top object %d >= object count %d", topObject, numObjects)
	}
	if offsetTableOffset < 8 || offsetTableOffset >= trailerStart {
		return nil, fmt.Errorf("bplist offset table offset %d out of bounds", offsetTableOffset)
	}
	avail := trailerStart - offsetTableOffset
	if numObjects > avail/offsetIntSize {
		return nil, errors.New("bplist offset table truncated")
	}

	offsets := make([]uint64, numObjects)
	pos := offsetTableOffset
	for i := uint64(0); i < numObjects; i++ {
		off := readBigEndianUint(data[pos : pos+offsetIntSize])
		if off < 8 || off >= offsetTableOffset {
			return nil, fmt.Errorf("bplist object %d offset %d out of bounds", i, off)
		}
		offsets[i] = off
		pos += offsetIntSize
	}

	dec := &bplistDecoder{
		data:              data,
		offsetTableOffset: offsetTableOffset,
		objectRefSize:     objectRefSize,
		offsets:           offsets,
		visiting:          make([]bool, numObjects),
	}
	return dec.decodeObject(topObject, 0)
}

func validBplistIntSize(n uint64) bool {
	return n == 1 || n == 2 || n == 4 || n == 8
}

func readBigEndianUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func (d *bplistDecoder) decodeObject(idx uint64, depth int) (any, error) {
	if depth > MaxPlistDepth {
		return nil, fmt.Errorf("bplist nesting exceeds maximum depth %d", MaxPlistDepth)
	}
	if idx >= uint64(len(d.offsets)) {
		return nil, fmt.Errorf("bplist object ref %d out of bounds", idx)
	}
	if d.visiting[idx] {
		return nil, fmt.Errorf("bplist cycle detected at object %d", idx)
	}
	d.decodedNodes++
	if d.decodedNodes > maxBplistDecodedNodes {
		return nil, errors.New("bplist decoded object budget exceeded")
	}

	d.visiting[idx] = true
	defer func() { d.visiting[idx] = false }()

	off := d.offsets[idx]
	limit := d.offsetTableOffset
	if off >= limit {
		return nil, fmt.Errorf("bplist object %d offset out of range", idx)
	}

	marker := d.data[off]
	objType := marker & 0xf0
	info := marker & 0x0f
	pos := off + 1

	switch objType {
	case 0x00:
		switch marker {
		case 0x00, 0x0f:
			return nil, nil
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		default:
			return nil, fmt.Errorf("bplist unknown primitive marker 0x%02x", marker)
		}

	case 0x10:
		return d.decodeInt(info, pos, limit)

	case 0x20:
		return d.decodeReal(info, pos, limit)

	case 0x30:
		if info != 3 {
			return nil, fmt.Errorf("bplist invalid date size info %d", info)
		}
		if pos+8 > limit {
			return nil, errors.New("bplist truncated date")
		}
		secs := math.Float64frombits(binary.BigEndian.Uint64(d.data[pos : pos+8]))
		if math.IsNaN(secs) || math.IsInf(secs, 0) {
			return nil, errors.New("bplist non-finite date")
		}
		whole, frac := math.Modf(secs)
		if whole > 1e12 || whole < -1e12 {
			return nil, errors.New("bplist date out of range")
		}
		return appleEpoch.Add(time.Duration(whole)*time.Second + time.Duration(frac*1e9)*time.Nanosecond).UTC(), nil

	case 0x40:
		n, next, err := d.readLength(info, pos, limit)
		if err != nil {
			return nil, err
		}
		if n > limit-next {
			return nil, errors.New("bplist truncated data object")
		}
		out := make([]byte, n)
		copy(out, d.data[next:next+n])
		return out, nil

	case 0x50:
		n, next, err := d.readLength(info, pos, limit)
		if err != nil {
			return nil, err
		}
		if n > limit-next {
			return nil, errors.New("bplist truncated ASCII string")
		}
		return string(d.data[next : next+n]), nil

	case 0x60:
		n, next, err := d.readLength(info, pos, limit)
		if err != nil {
			return nil, err
		}
		if n > (limit-next)/2 {
			return nil, errors.New("bplist truncated UTF-16BE string")
		}
		u16 := make([]uint16, n)
		for i := uint64(0); i < n; i++ {
			u16[i] = binary.BigEndian.Uint16(d.data[next+i*2 : next+i*2+2])
		}
		return string(utf16.Decode(u16)), nil

	case 0x80:
		nbytes := uint64(info) + 1
		if nbytes > 8 || pos+nbytes > limit {
			return nil, errors.New("bplist invalid or truncated UID")
		}
		return PlistUID(readBigEndianUint(d.data[pos : pos+nbytes])), nil

	case 0xA0, 0xC0:
		count, next, err := d.readLength(info, pos, limit)
		if err != nil {
			return nil, err
		}
		if count > MaxPlistObjects {
			return nil, fmt.Errorf("bplist array size %d exceeds limit", count)
		}
		refSize := d.objectRefSize
		if count > (limit-next)/refSize {
			return nil, errors.New("bplist truncated array")
		}
		arr := make([]any, count)
		for i := uint64(0); i < count; i++ {
			ref := readBigEndianUint(d.data[next+i*refSize : next+(i+1)*refSize])
			val, err := d.decodeObject(ref, depth+1)
			if err != nil {
				return nil, err
			}
			arr[i] = val
		}
		return arr, nil

	case 0xD0:
		count, next, err := d.readLength(info, pos, limit)
		if err != nil {
			return nil, err
		}
		if count > MaxPlistObjects {
			return nil, fmt.Errorf("bplist dict size %d exceeds limit", count)
		}
		refSize := d.objectRefSize
		if count > (limit-next)/(2*refSize) {
			return nil, errors.New("bplist truncated dict")
		}
		dict := make(map[string]any, count)
		valBase := next + count*refSize
		for i := uint64(0); i < count; i++ {
			keyRef := readBigEndianUint(d.data[next+i*refSize : next+(i+1)*refSize])
			keyVal, err := d.decodeObject(keyRef, depth+1)
			if err != nil {
				return nil, err
			}
			keyStr, ok := keyVal.(string)
			if !ok {
				return nil, fmt.Errorf("bplist dict key is %T, expected string", keyVal)
			}
			valRef := readBigEndianUint(d.data[valBase+i*refSize : valBase+(i+1)*refSize])
			val, err := d.decodeObject(valRef, depth+1)
			if err != nil {
				return nil, err
			}
			dict[keyStr] = val
		}
		return dict, nil

	default:
		return nil, fmt.Errorf("bplist unsupported object marker 0x%02x", marker)
	}
}

func (d *bplistDecoder) decodeInt(info byte, pos, limit uint64) (int64, error) {
	if info > 4 {
		return 0, fmt.Errorf("bplist unsupported integer width exponent %d", info)
	}
	nbytes := uint64(1) << info
	if pos+nbytes > limit {
		return 0, errors.New("bplist truncated integer")
	}
	raw := d.data[pos : pos+nbytes]
	switch nbytes {
	case 1:
		return int64(raw[0]), nil
	case 2:
		return int64(binary.BigEndian.Uint16(raw)), nil
	case 4:
		return int64(binary.BigEndian.Uint32(raw)), nil
	case 8:
		return twosComplementInt64(binary.BigEndian.Uint64(raw)), nil
	case 16:
		hi := binary.BigEndian.Uint64(raw[:8])
		lo := binary.BigEndian.Uint64(raw[8:])
		if hi == 0 && lo <= math.MaxInt64 {
			return int64(lo), nil
		}
		if hi == math.MaxUint64 && lo >= 1<<63 {
			return twosComplementInt64(lo), nil
		}
		return 0, errors.New("bplist 16-byte integer overflows int64")
	default:
		return 0, errors.New("bplist invalid integer width")
	}
}

func twosComplementInt64(u uint64) int64 {
	if u <= math.MaxInt64 {
		return int64(u)
	}
	inv := ^u
	if inv <= math.MaxInt64 {
		return -int64(inv) - 1
	}
	return math.MinInt64
}

func (d *bplistDecoder) decodeReal(info byte, pos, limit uint64) (float64, error) {
	switch info {
	case 2:
		if pos+4 > limit {
			return 0, errors.New("bplist truncated float32")
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(d.data[pos : pos+4]))), nil
	case 3:
		if pos+8 > limit {
			return 0, errors.New("bplist truncated float64")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(d.data[pos : pos+8])), nil
	default:
		return 0, fmt.Errorf("bplist unsupported real width exponent %d", info)
	}
}

func (d *bplistDecoder) readLength(info byte, pos, limit uint64) (uint64, uint64, error) {
	if info < 0x0f {
		return uint64(info), pos, nil
	}
	if pos >= limit {
		return 0, 0, errors.New("bplist truncated extended length marker")
	}
	lenMarker := d.data[pos]
	if (lenMarker & 0xf0) != 0x10 {
		return 0, 0, fmt.Errorf("bplist expected integer length marker, got 0x%02x", lenMarker)
	}
	exp := lenMarker & 0x0f
	if exp > 3 {
		return 0, 0, fmt.Errorf("bplist extended length width exponent %d too large", exp)
	}
	nbytes := uint64(1) << exp
	if pos+1+nbytes > limit {
		return 0, 0, errors.New("bplist truncated extended length integer")
	}
	raw := d.data[pos+1 : pos+1+nbytes]
	if nbytes == 8 {
		u := binary.BigEndian.Uint64(raw)
		if u > math.MaxInt64 {
			return 0, 0, errors.New("bplist negative length")
		}
		return u, pos + 1 + nbytes, nil
	}
	return readBigEndianUint(raw), pos + 1 + nbytes, nil
}

// --- XML Plist parser ---

type xmlPlistDecoder struct {
	dec     *xml.Decoder
	objects int
}

func parseXMLPlist(data []byte) (any, error) {
	d := &xmlPlistDecoder{
		dec: xml.NewDecoder(bytes.NewReader(data)),
	}
	for {
		tok, err := d.dec.Token()
		if err != nil {
			return nil, fmt.Errorf("xml plist: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local != "plist" {
			return nil, fmt.Errorf("xml plist: unexpected root element <%s>", start.Name.Local)
		}
		return d.decodePlistRoot()
	}
}

func (x *xmlPlistDecoder) decodePlistRoot() (any, error) {
	var result any
	seenValue := false
	for {
		tok, err := x.dec.Token()
		if err != nil {
			return nil, fmt.Errorf("xml plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if seenValue {
				return nil, errors.New("xml plist: multiple root values")
			}
			val, err := x.decodeElement(t, 0)
			if err != nil {
				return nil, err
			}
			result = val
			seenValue = true
		case xml.EndElement:
			if t.Name.Local == "plist" {
				if !seenValue {
					return nil, errors.New("xml plist: empty <plist> element")
				}
				return result, nil
			}
		}
	}
}

func (x *xmlPlistDecoder) decodeElement(start xml.StartElement, depth int) (any, error) {
	if depth > MaxPlistDepth {
		return nil, fmt.Errorf("xml plist nesting exceeds maximum depth %d", MaxPlistDepth)
	}
	x.objects++
	if x.objects > MaxPlistObjects {
		return nil, fmt.Errorf("xml plist object count exceeds limit %d", MaxPlistObjects)
	}

	switch start.Name.Local {
	case "dict":
		return x.decodeDict(depth + 1)
	case "array":
		return x.decodeArray(depth + 1)
	case "string":
		return x.readText("string")
	case "integer":
		s, err := x.readText("integer")
		if err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		n, err := strconv.ParseInt(s, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("xml plist invalid integer %q: %w", s, err)
		}
		return n, nil
	case "real":
		s, err := x.readText("real")
		if err != nil {
			return nil, err
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			return nil, fmt.Errorf("xml plist invalid real %q: %w", s, err)
		}
		return f, nil
	case "true":
		if err := x.skipToEnd("true"); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := x.skipToEnd("false"); err != nil {
			return nil, err
		}
		return false, nil
	case "date":
		s, err := x.readText("date")
		if err != nil {
			return nil, err
		}
		ts, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
		if err != nil {
			ts, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("xml plist invalid date %q: %w", s, err)
			}
		}
		return ts.UTC(), nil
	case "data":
		s, err := x.readText("data")
		if err != nil {
			return nil, err
		}
		clean := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\n', '\r':
				return -1
			default:
				return r
			}
		}, s)
		b, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("xml plist invalid base64 data: %w", err)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("xml plist: unsupported element <%s>", start.Name.Local)
	}
}

func (x *xmlPlistDecoder) decodeDict(depth int) (map[string]any, error) {
	if depth > MaxPlistDepth {
		return nil, fmt.Errorf("xml plist nesting exceeds maximum depth %d", MaxPlistDepth)
	}
	dict := make(map[string]any)
	for {
		tok, err := x.dec.Token()
		if err != nil {
			return nil, fmt.Errorf("xml plist dict: %w", err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return dict, nil
			}
			return nil, fmt.Errorf("xml plist dict: unexpected </%s>", t.Name.Local)
		case xml.StartElement:
			if t.Name.Local != "key" {
				return nil, fmt.Errorf("xml plist dict: expected <key>, got <%s>", t.Name.Local)
			}
			key, err := x.readText("key")
			if err != nil {
				return nil, err
			}
			valStart, err := x.nextStartElement("dict")
			if err != nil {
				return nil, fmt.Errorf("xml plist dict key %q missing value: %w", key, err)
			}
			val, err := x.decodeElement(valStart, depth)
			if err != nil {
				return nil, err
			}
			dict[key] = val
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, errors.New("xml plist dict: unexpected character data")
			}
		}
	}
}

func (x *xmlPlistDecoder) decodeArray(depth int) ([]any, error) {
	if depth > MaxPlistDepth {
		return nil, fmt.Errorf("xml plist nesting exceeds maximum depth %d", MaxPlistDepth)
	}
	var arr []any
	for {
		tok, err := x.dec.Token()
		if err != nil {
			return nil, fmt.Errorf("xml plist array: %w", err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "array" {
				return arr, nil
			}
			return nil, fmt.Errorf("xml plist array: unexpected </%s>", t.Name.Local)
		case xml.StartElement:
			val, err := x.decodeElement(t, depth)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, errors.New("xml plist array: unexpected character data")
			}
		}
	}
}

func (x *xmlPlistDecoder) nextStartElement(parent string) (xml.StartElement, error) {
	for {
		tok, err := x.dec.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.EndElement:
			return xml.StartElement{}, fmt.Errorf("unexpected </%s> inside <%s>", t.Name.Local, parent)
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return xml.StartElement{}, errors.New("unexpected character data")
			}
		}
	}
}

func (x *xmlPlistDecoder) readText(tag string) (string, error) {
	var b strings.Builder
	for {
		tok, err := x.dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("xml plist: unexpected EOF in <%s>", tag)
			}
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local != tag {
				return "", fmt.Errorf("xml plist: mismatched closing tag </%s> for <%s>", t.Name.Local, tag)
			}
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("xml plist: unexpected nested <%s> inside <%s>", t.Name.Local, tag)
		}
	}
}

func (x *xmlPlistDecoder) skipToEnd(tag string) error {
	for {
		tok, err := x.dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != tag {
				return fmt.Errorf("xml plist: mismatched closing tag </%s> for <%s>", t.Name.Local, tag)
			}
			return nil
		case xml.StartElement:
			return fmt.Errorf("xml plist: unexpected nested <%s> inside <%s>", t.Name.Local, tag)
		}
	}
}
