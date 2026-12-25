package darwin

import (
	"encoding/binary"
	"testing"
)

func TestSocketEnumerationRequiresCompleteFrames(t *testing.T) {
	empty := buildTestPCBStream(nil)
	if rows, partial := ParsePCBListN(empty, "tcp", 1); partial || len(rows) != 0 {
		t.Fatal("empty complete table is conclusive")
	}
	bad := append([]byte(nil), empty...)
	binary.LittleEndian.PutUint32(bad[24:], 7)
	for _, raw := range [][]byte{nil, empty[:24], empty[:47], bad} {
		if _, partial := ParsePCBListN(raw, "tcp", 1); !partial {
			t.Errorf("malformed table of length %d classified as complete", len(raw))
		}
	}
}
