package netsec

import "testing"

func FuzzNetworkReportSchema(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.network.report/v1","source":"fuzz","scope":"lab","assets":[{"id":"a1","class":"router"}]}`))
	f.Add([]byte(`{"schema":"lasa.fleet.report/v1","source":"fuzz"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			return
		}
		_, _ = ParseTopologyImport(raw)
	})
}
