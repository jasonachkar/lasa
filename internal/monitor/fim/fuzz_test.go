package fim

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzFIMCheckpointDecode(f *testing.F) {
	f.Add([]byte(`{"schema_version":"fim-checkpoint-v1","updated_at":"2026-12-20T12:00:00Z","roots":["/etc"],"gap_detected":false,"events_total":4}`))
	f.Add([]byte(`{"schema_version":"fim-checkpoint-v1","gap_detected":true,"gap_reason":"overflow"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "cp.json")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return
		}
		_, _ = LoadCheckpoint(p)
	})
}
