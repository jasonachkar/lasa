package netsec

import (
	"testing"
	"time"
)

func FuzzDeviceEvidenceImport(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.network.report/v1","source":"fuzz","assets":[{"id":"r1","class":"router","evidence":[{"id":"e1","key":"dev.firmware.supported","value":"true","source_type":"unverified_offline_import"}]}]}`))
	f.Add([]byte(`{"assets":[{"id":"x","device_evidence":{"dev.mgmt.wan_exposed":"not-a-bool"}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		imp, err := ParseTopologyImport(data)
		if err != nil {
			return
		}
		env := CombineOfflineReports(nil, []TopologyImport{imp}, time.Now().UTC())
		_ = EvaluateCrossAssetControls(env)
		_ = SummarizePosture(env, PostureFilter{})
	})
}
