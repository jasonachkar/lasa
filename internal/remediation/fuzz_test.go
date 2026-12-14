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
		var j ExecutionJournal
		_ = StrictDecodeJSON(data, &j)
		_ = ValidateLifecycleHistory(j)
	})
}

func FuzzLifecycleTransition(f *testing.F) {
	f.Add("pending", "mutation_verified")
	f.Add("mutation_intent", "mutation_attempted")
	f.Add("", "rollback_verified")
	f.Fuzz(func(t *testing.T, from, to string) {
		_ = ValidateLifecycleTransition(from, to)
		_, _ = lifecyclePath(from, to)
	})
}
