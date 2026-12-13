package remediation

import "testing"

func FuzzStrictDecodePlanAndBundle(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.remediation-plan/v1","host_id":"h1","actions":[]}`))
	f.Add([]byte(`{"schema":"lasa.remediation-plan/v1","unknown_field":1}`))
	f.Add([]byte(`{"schema":"lasa.remediation-rollback/v1","host_id":"h1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var p Plan
		_ = StrictDecodeJSON(data, &p)
		var b RollbackBundle
		_ = StrictDecodeJSON(data, &b)
	})
}
