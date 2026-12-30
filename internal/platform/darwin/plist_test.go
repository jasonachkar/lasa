package darwin

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// bplistBuilder constructs synthetic bplist00 test fixtures cleanly in pure Go.
type bplistBuilder struct {
	objects [][]byte
}

func (b *bplistBuilder) add(raw []byte) uint8 {
	idx := uint8(len(b.objects))
	b.objects = append(b.objects, raw)
	return idx
}

func (b *bplistBuilder) finish(top uint8) []byte {
	var buf bytes.Buffer
	buf.WriteString("bplist00")
	offsets := make([]uint16, len(b.objects))
	for i, obj := range b.objects {
		offsets[i] = uint16(buf.Len())
		buf.Write(obj)
	}
	offsetTableOffset := uint64(buf.Len())
	for _, off := range offsets {
		_ = binary.Write(&buf, binary.BigEndian, off)
	}
	var trailer [32]byte
	trailer[6] = 2 // offsetIntSize = 2
	trailer[7] = 1 // objectRefSize = 1
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(b.objects)))
	binary.BigEndian.PutUint64(trailer[16:24], uint64(top))
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOffset)
	buf.Write(trailer[:])
	return buf.Bytes()
}

func encodeASCIIString(s string) []byte {
	var buf bytes.Buffer
	if len(s) < 15 {
		buf.WriteByte(0x50 | byte(len(s)))
	} else {
		buf.WriteByte(0x5f)
		buf.WriteByte(0x10) // 1-byte int length
		buf.WriteByte(byte(len(s)))
	}
	buf.WriteString(s)
	return buf.Bytes()
}

func encodeUTF16String(s string) []byte {
	units := utf16.Encode([]rune(s))
	var buf bytes.Buffer
	buf.WriteByte(0x60 | byte(len(units)))
	for _, u := range units {
		_ = binary.Write(&buf, binary.BigEndian, u)
	}
	return buf.Bytes()
}

func TestParseXMLPlistAllTypes(t *testing.T) {
	xmlData := []byte("\xEF\xBB\xBF" + `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.example.daemon</string>
	<key>RunAtLoad</key>
	<true/>
	<key>Disabled</key>
	<false/>
	<key>Count</key>
	<integer>-42</integer>
	<key>Ratio</key>
	<real>3.25</real>
	<key>Timestamp</key>
	<date>2025-02-03T04:05:06Z</date>
	<key>Payload</key>
	<data>aGVsbG8=
	</data>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/true</string>
		<string>--flag</string>
	</array>
	<key>Nested</key>
	<dict>
		<key>Inner</key>
		<string>ok</string>
	</dict>
</dict>
</plist>`)

	dict, err := ParsePlistDict(xmlData)
	if err != nil {
		t.Fatalf("ParsePlistDict failed: %v", err)
	}
	if s, ok := PlistString(dict, "Label"); !ok || s != "com.example.daemon" {
		t.Errorf("Label = %q, %v", s, ok)
	}
	if b, ok := PlistBool(dict, "RunAtLoad"); !ok || !b {
		t.Errorf("RunAtLoad = %v, %v", b, ok)
	}
	if b, ok := PlistBool(dict, "Disabled"); !ok || b {
		t.Errorf("Disabled = %v, %v", b, ok)
	}
	if n, ok := PlistInt(dict, "Count"); !ok || n != -42 {
		t.Errorf("Count = %d, %v", n, ok)
	}
	if f, ok := dict["Ratio"].(float64); !ok || f != 3.25 {
		t.Errorf("Ratio = %v", dict["Ratio"])
	}
	if ts, ok := dict["Timestamp"].(time.Time); !ok || ts.Year() != 2025 {
		t.Errorf("Timestamp = %v", dict["Timestamp"])
	}
	if raw, ok := dict["Payload"].([]byte); !ok || string(raw) != "hello" {
		t.Errorf("Payload = %q, %v", raw, ok)
	}
	if args, ok := PlistStringSlice(dict, "ProgramArguments"); !ok || len(args) != 2 || args[0] != "/usr/bin/true" {
		t.Errorf("ProgramArguments = %v, %v", args, ok)
	}
	if nested, ok := PlistDict(dict, "Nested"); !ok || nested["Inner"] != "ok" {
		t.Errorf("Nested = %v, %v", nested, ok)
	}
}

func TestParseBinaryPlistAllTypes(t *testing.T) {
	var b bplistBuilder
	kStr := b.add(encodeASCIIString("ascii_long_key_12345"))
	vStr := b.add(encodeASCIIString("long_ascii_value_0123456789"))
	kU16 := b.add(encodeASCIIString("utf16"))
	vU16 := b.add(encodeUTF16String("macOS✓"))
	kInt1 := b.add(encodeASCIIString("int1"))
	vInt1 := b.add([]byte{0x10, 7})
	kInt2 := b.add(encodeASCIIString("int2"))
	vInt2 := b.add([]byte{0x11, 0x01, 0x02})
	kInt4 := b.add(encodeASCIIString("int4"))
	vInt4 := b.add([]byte{0x12, 0x00, 0x01, 0x00, 0x00})
	kInt8 := b.add(encodeASCIIString("int8"))
	vInt8 := b.add([]byte{0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf6}) // -10
	kInt16 := b.add(encodeASCIIString("int16"))
	vInt16 := b.add([]byte{0x14, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) // -1
	kF32 := b.add(encodeASCIIString("f32"))
	var f32Raw [5]byte
	f32Raw[0] = 0x22
	binary.BigEndian.PutUint32(f32Raw[1:], math.Float32bits(1.5))
	vF32 := b.add(f32Raw[:])
	kF64 := b.add(encodeASCIIString("f64"))
	var f64Raw [9]byte
	f64Raw[0] = 0x23
	binary.BigEndian.PutUint64(f64Raw[1:], math.Float64bits(2.75))
	vF64 := b.add(f64Raw[:])
	kBoolT := b.add(encodeASCIIString("true"))
	vBoolT := b.add([]byte{0x09})
	kBoolF := b.add(encodeASCIIString("false"))
	vBoolF := b.add([]byte{0x08})
	kNull := b.add(encodeASCIIString("null"))
	vNull := b.add([]byte{0x00})
	kDate := b.add(encodeASCIIString("date"))
	var dateRaw [9]byte
	dateRaw[0] = 0x33
	binary.BigEndian.PutUint64(dateRaw[1:], math.Float64bits(86400.0))
	vDate := b.add(dateRaw[:])
	kData := b.add(encodeASCIIString("data"))
	vData := b.add([]byte{0x44, 0xde, 0xad, 0xbe, 0xef})
	kUID := b.add(encodeASCIIString("uid"))
	vUID := b.add([]byte{0x81, 0x01, 0x05}) // 261
	kArr := b.add(encodeASCIIString("arr"))
	vArr := b.add([]byte{0xA2, vBoolT, vBoolF})
	kSet := b.add(encodeASCIIString("set"))
	vSet := b.add([]byte{0xC1, vInt1})

	keys := []uint8{kStr, kU16, kInt1, kInt2, kInt4, kInt8, kInt16, kF32, kF64, kBoolT, kBoolF, kNull, kDate, kData, kUID, kArr, kSet}
	vals := []uint8{vStr, vU16, vInt1, vInt2, vInt4, vInt8, vInt16, vF32, vF64, vBoolT, vBoolF, vNull, vDate, vData, vUID, vArr, vSet}

	var dictRaw bytes.Buffer
	dictRaw.WriteByte(0xdf)
	dictRaw.WriteByte(0x10)
	dictRaw.WriteByte(byte(len(keys)))
	dictRaw.Write(keys)
	dictRaw.Write(vals)
	root := b.add(dictRaw.Bytes())

	raw := b.finish(root)
	dict, err := ParsePlistDict(raw)
	if err != nil {
		t.Fatalf("ParsePlistDict(bplist00) failed: %v", err)
	}
	if s, ok := PlistString(dict, "ascii_long_key_12345"); !ok || s != "long_ascii_value_0123456789" {
		t.Errorf("ascii = %q %v", s, ok)
	}
	if s, ok := PlistString(dict, "utf16"); !ok || s != "macOS✓" {
		t.Errorf("utf16 = %q %v", s, ok)
	}
	if n, ok := PlistInt(dict, "int1"); !ok || n != 7 {
		t.Errorf("int1 = %d %v", n, ok)
	}
	if n, ok := PlistInt(dict, "int2"); !ok || n != 0x0102 {
		t.Errorf("int2 = %d %v", n, ok)
	}
	if n, ok := PlistInt(dict, "int4"); !ok || n != 0x10000 {
		t.Errorf("int4 = %d %v", n, ok)
	}
	if n, ok := PlistInt(dict, "int8"); !ok || n != -10 {
		t.Errorf("int8 = %d %v", n, ok)
	}
	if n, ok := PlistInt(dict, "int16"); !ok || n != -1 {
		t.Errorf("int16 = %d %v", n, ok)
	}
	if dict["f32"] != float64(1.5) || dict["f64"] != float64(2.75) {
		t.Errorf("reals = %v, %v", dict["f32"], dict["f64"])
	}
	if bVal, ok := PlistBool(dict, "true"); !ok || !bVal {
		t.Errorf("true = %v %v", bVal, ok)
	}
	if bVal, ok := PlistBool(dict, "false"); !ok || bVal {
		t.Errorf("false = %v %v", bVal, ok)
	}
	if dict["null"] != nil {
		t.Errorf("null = %v", dict["null"])
	}
	if ts, ok := dict["date"].(time.Time); !ok || !ts.Equal(appleEpoch.Add(24*time.Hour)) {
		t.Errorf("date = %v", dict["date"])
	}
	if rawData, ok := dict["data"].([]byte); !ok || !bytes.Equal(rawData, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("data = %x", rawData)
	}
	if uid, ok := PlistInt(dict, "uid"); !ok || uid != 261 {
		t.Errorf("uid = %d %v", uid, ok)
	}
	if arr, ok := dict["arr"].([]any); !ok || len(arr) != 2 {
		t.Errorf("arr = %v", dict["arr"])
	}
	if set, ok := dict["set"].([]any); !ok || len(set) != 1 {
		t.Errorf("set = %v", dict["set"])
	}
}

func TestParsePlistRejectsMalformedAndCycles(t *testing.T) {
	// Self-referential bplist array cycle: obj 0 = [obj 0]
	var cycle bplistBuilder
	cycle.add([]byte{0xA1, 0x00})
	if _, err := ParsePlist(cycle.finish(0)); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}

	// Excessively deep XML plist
	deepXML := `<plist version="1.0">` + strings.Repeat("<array>", MaxPlistDepth+5) + strings.Repeat("</array>", MaxPlistDepth+5) + `</plist>`
	if _, err := ParsePlist([]byte(deepXML)); err == nil {
		t.Fatal("expected depth error on deep XML plist")
	}

	// Bad cases
	badInputs := [][]byte{
		nil,
		[]byte("not a plist"),
		[]byte("bplist00short"),
		[]byte(`<notplist/>`),
		[]byte(`<plist version="1.0"></plist>`),
		[]byte(`<plist version="1.0"><string>a</string><string>b</string></plist>`),
		[]byte(`<plist version="1.0"><integer>abc</integer></plist>`),
		[]byte(`<plist version="1.0"><real>nope</real></plist>`),
		[]byte(`<plist version="1.0"><date>nope</date></plist>`),
		[]byte(`<plist version="1.0"><data>***</data></plist>`),
		[]byte(`<plist version="1.0"><unknown/></plist>`),
		[]byte(`<plist version="1.0"><dict><string>missingkey</string></dict></plist>`),
		[]byte(`<plist version="1.0"><dict><key>k</key></dict></plist>`),
		[]byte(`<plist version="1.0"><dict>stray</dict></plist>`),
		[]byte(`<plist version="1.0"><array>stray</array></plist>`),
		[]byte(`<plist version="1.0"><true><nested/></true></plist>`),
		[]byte(`<plist version="1.0"><string><nested/></string></plist>`),
	}
	for i, in := range badInputs {
		if _, err := ParsePlist(in); err == nil {
			t.Errorf("badInput[%d] %q: expected error, got nil", i, string(in))
		}
	}

	// Non-dict root rejected by ParsePlistDict
	if _, err := ParsePlistDict([]byte(`<plist version="1.0"><array/></plist>`)); err == nil {
		t.Fatal("expected ParsePlistDict to reject array root")
	}

	// Oversized input rejected
	big := make([]byte, MaxPlistBytes+1)
	if _, err := ParsePlist(big); err == nil {
		t.Fatal("expected size cap error")
	}

	// Malformed binary trailer (invalid offsetIntSize=3)
	badTrailer := make([]byte, 48)
	copy(badTrailer, "bplist00")
	badTrailer[len(badTrailer)-32+6] = 3
	badTrailer[len(badTrailer)-32+7] = 1
	if _, err := ParsePlist(badTrailer); err == nil {
		t.Fatal("expected invalid offset int size error")
	}

	// Helper edge cases
	if _, ok := PlistBool(nil, "k"); ok {
		t.Fatal("expected false on nil dict")
	}
	if _, ok := PlistInt(nil, "k"); ok {
		t.Fatal("expected false on nil dict")
	}
	if _, ok := PlistString(nil, "k"); ok {
		t.Fatal("expected false on nil dict")
	}
	if _, ok := PlistStringSlice(nil, "k"); ok {
		t.Fatal("expected false on nil dict")
	}
	if _, ok := PlistDict(nil, "k"); ok {
		t.Fatal("expected false on nil dict")
	}
	mixed := map[string]any{
		"int":    int(5),
		"uint64": uint64(9),
		"bigu64": uint64(math.MaxUint64),
		"strarr": []string{"a", "b"},
		"badarr": []any{"a", 123},
	}
	if n, ok := PlistInt(mixed, "int"); !ok || n != 5 {
		t.Fatalf("PlistInt(int) = %d, %v", n, ok)
	}
	if n, ok := PlistInt(mixed, "uint64"); !ok || n != 9 {
		t.Fatalf("PlistInt(uint64) = %d, %v", n, ok)
	}
	if _, ok := PlistInt(mixed, "bigu64"); ok {
		t.Fatal("expected overflow uint64 to fail PlistInt")
	}
	if s, ok := PlistStringSlice(mixed, "strarr"); !ok || len(s) != 2 {
		t.Fatalf("PlistStringSlice([]string) = %v, %v", s, ok)
	}
	if _, ok := PlistStringSlice(mixed, "badarr"); ok {
		t.Fatal("expected non-string element in PlistStringSlice to fail")
	}
	if _, ok := PlistString(mixed, "missing"); ok {
		t.Fatal("expected missing key false")
	}
	if _, ok := PlistInt(mixed, "missing"); ok {
		t.Fatal("expected missing key false")
	}
	if _, ok := PlistInt(mixed, "strarr"); ok {
		t.Fatal("expected wrong type false")
	}
	if _, ok := PlistStringSlice(mixed, "int"); ok {
		t.Fatal("expected wrong type false")
	}
	if _, ok := PlistDict(mixed, "missing"); ok {
		t.Fatal("expected missing key false")
	}
}

func TestParseBinaryPlistSecurityErrors(t *testing.T) {
	makeTrailer := func(offSize, refSize byte, numObj, topObj, offTblOff uint64, body []byte) []byte {
		var buf bytes.Buffer
		buf.WriteString("bplist00")
		buf.Write(body)
		var tr [32]byte
		tr[6] = offSize
		tr[7] = refSize
		binary.BigEndian.PutUint64(tr[8:16], numObj)
		binary.BigEndian.PutUint64(tr[16:24], topObj)
		binary.BigEndian.PutUint64(tr[24:32], offTblOff)
		buf.Write(tr[:])
		return buf.Bytes()
	}

	// Trailer validation errors
	cases := []struct {
		name string
		data []byte
	}{
		{"bad ref size", makeTrailer(1, 3, 1, 0, 9, []byte{0x08, 8})},
		{"zero objects", makeTrailer(1, 1, 0, 0, 9, []byte{0x08, 8})},
		{"top >= numObj", makeTrailer(1, 1, 1, 1, 9, []byte{0x08, 8})},
		{"offTbl < 8", makeTrailer(1, 1, 1, 0, 4, []byte{0x08, 8})},
		{"truncated offTbl", makeTrailer(2, 1, 2, 0, 9, []byte{0x08, 8})},
		{"obj offset out of bounds", makeTrailer(1, 1, 1, 0, 9, []byte{0x08, 99})},
		{"unknown primitive 0x05", makeTrailer(1, 1, 1, 0, 9, []byte{0x05, 8})},
		{"invalid date info", makeTrailer(1, 1, 1, 0, 9, []byte{0x32, 8})},
		{"truncated date", makeTrailer(1, 1, 1, 0, 10, []byte{0x33, 0, 8})},
		{"NaN date", makeTrailer(1, 1, 1, 0, 17, []byte{0x33, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0, 8})},
		{"truncated data", makeTrailer(1, 1, 1, 0, 10, []byte{0x44, 0xaa, 8})},
		{"truncated ascii", makeTrailer(1, 1, 1, 0, 10, []byte{0x55, 'a', 8})},
		{"truncated utf16", makeTrailer(1, 1, 1, 0, 10, []byte{0x63, 0, 8})},
		{"truncated uid", makeTrailer(1, 1, 1, 0, 10, []byte{0x83, 1, 8})},
		{"truncated array", makeTrailer(1, 1, 1, 0, 10, []byte{0xA3, 0, 8})},
		{"truncated dict", makeTrailer(1, 1, 1, 0, 10, []byte{0xD2, 0, 8})},
		{"unsupported marker 0x70", makeTrailer(1, 1, 1, 0, 9, []byte{0x70, 8})},
		{"bad int width 0x15", makeTrailer(1, 1, 1, 0, 9, []byte{0x15, 8})},
		{"truncated int", makeTrailer(1, 1, 1, 0, 10, []byte{0x12, 0, 8})},
		{"16-byte int overflow", makeTrailer(1, 1, 1, 0, 25, append([]byte{0x14, 0x01}, append(make([]byte, 15), 8)...))},
		{"bad real width 0x21", makeTrailer(1, 1, 1, 0, 9, []byte{0x21, 8})},
		{"truncated f32", makeTrailer(1, 1, 1, 0, 10, []byte{0x22, 0, 8})},
		{"truncated f64", makeTrailer(1, 1, 1, 0, 10, []byte{0x23, 0, 8})},
		{"extlen truncated", makeTrailer(1, 1, 1, 0, 9, []byte{0x5f, 8})},
		{"extlen non-int", makeTrailer(1, 1, 1, 0, 10, []byte{0x5f, 0x20, 8})},
		{"extlen width > 3", makeTrailer(1, 1, 1, 0, 10, []byte{0x5f, 0x14, 8})},
		{"extlen truncated int", makeTrailer(1, 1, 1, 0, 11, []byte{0x5f, 0x11, 0, 8})},
		{"extlen negative 8-byte", makeTrailer(1, 1, 1, 0, 18, []byte{0x5f, 0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 8})},
	}
	for _, tc := range cases {
		if _, err := ParsePlist(tc.data); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}

	// Non-string dict key
	var nonStr bplistBuilder
	k := nonStr.add([]byte{0x10, 1})
	v := nonStr.add([]byte{0x09})
	d := nonStr.add([]byte{0xD1, k, v})
	if _, err := ParsePlist(nonStr.finish(d)); err == nil {
		t.Error("expected non-string dict key error")
	}

	// Excessive binary nesting depth
	var deep bplistBuilder
	cur := deep.add([]byte{0x09})
	for i := 0; i <= MaxPlistDepth+2; i++ {
		cur = deep.add([]byte{0xA1, cur})
	}
	if _, err := ParsePlist(deep.finish(cur)); err == nil {
		t.Error("expected max depth error on binary plist")
	}
}

func FuzzParsePlist(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>a</key><string>b</string></dict></plist>`))
	f.Add([]byte(`<plist version="1.0"><array><integer>1</integer><true/><false/></array></plist>`))
	var b bplistBuilder
	k := b.add(encodeASCIIString("k"))
	v := b.add([]byte{0x10, 42})
	root := b.add([]byte{0xD1, k, v})
	f.Add(b.finish(root))
	f.Add([]byte("bplist00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParsePlist(data)
	})
}

func TestParseBinaryPlistFarDateNoOverflow(t *testing.T) {
	// NSDate.distantFuture = 63113904000.0 (4001-01-01T00:00:00Z), which overflows time.Duration (int64 ns).
	// Also test negative distantPast = -63114076800.0 (0001-01-01T00:00:00Z) and a fractional date.
	cases := []struct {
		name string
		secs float64
		want time.Time
	}{
		{"distant_future", 63113904000.0, time.Date(4001, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"duration_overflow_2e10", 2e10, time.Unix(978307200+20000000000, 0).UTC()},
		{"distant_past", -63114076800.0, time.Date(0, 12, 30, 0, 0, 0, 0, time.UTC)},
		{"negative_fractional", -1.5, time.Date(2000, 12, 31, 23, 59, 58, 500000000, time.UTC)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b bplistBuilder
			var raw [9]byte
			raw[0] = 0x33
			binary.BigEndian.PutUint64(raw[1:], math.Float64bits(tc.secs))
			top := b.add(raw[:])
			got, err := ParsePlist(b.finish(top))
			if err != nil {
				t.Fatalf("ParsePlist(%v) failed: %v", tc.secs, err)
			}
			ts, ok := got.(time.Time)
			if !ok {
				t.Fatalf("expected time.Time, got %T", got)
			}
			if !ts.Equal(tc.want) {
				t.Fatalf("got %s, want %s", ts.Format(time.RFC3339Nano), tc.want.Format(time.RFC3339Nano))
			}
		})
	}
}
