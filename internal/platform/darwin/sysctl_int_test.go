//go:build darwin

package darwin

import "testing"

func TestParseDarwinSysctlRawReads32And64BitIntegers(t *testing.T) {
	if v, ok := parseDarwinSysctlRaw([]byte{0x2a, 0x00, 0x00, 0x00}); !ok || v != 42 {
		t.Fatalf("32-bit sysctl parse = %d ok=%t", v, ok)
	}
	raw64 := []byte{0x1e, 0x85, 0xeb, 0x51, 0x06, 0x00, 0x00, 0x00} // 27144193310 little-endian
	if v, ok := parseDarwinSysctlRaw(raw64); !ok || v != 27144193310 {
		t.Fatalf("64-bit sysctl parse = %d ok=%t", v, ok)
	}
	if _, ok := parseDarwinSysctlRaw([]byte{0x01, 0x02, 0x03}); ok {
		t.Fatal("odd-width sysctl value was accepted")
	}
}
