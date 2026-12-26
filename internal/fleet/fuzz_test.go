package fleet

import "testing"

func FuzzFleetState(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.fleet.state/v1","updated_at":"2026-12-25T00:00:00Z","devices":[]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseState(data)
	})
}
