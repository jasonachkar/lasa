package netsec

import (
	"fmt"
	"testing"
	"time"
)

func FuzzTopologyImport(f *testing.F) {
	f.Add([]byte(`{"schema":"lasa.network.report/v1","source":"fuzz","assets":[{"id":"a1","class":"router","device_evidence":{"dev.mgmt.wan_exposed":"false"}}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		imp, err := ParseTopologyImport(data)
		if err != nil {
			return
		}
		env := CombineOfflineReports(nil, []TopologyImport{imp}, time.Now().UTC())
		_ = SummarizePosture(env, PostureFilter{})
	})
}

func FuzzGraphImpactInputs(f *testing.F) {
	f.Add("a", "b", "managed_by", false)
	f.Add("a", "a", "depends_on", true)
	f.Add("", "b", "unknown", false)
	f.Fuzz(func(t *testing.T, from, to, rel string, mitigated bool) {
		env := Environment{
			Schema: NetworkReportSchema,
			Mode:   ModeOfflineCombined,
			Assets: []Asset{
				{ID: from, Class: AssetLinuxServer, Enrollment: EnrollmentImported},
				{ID: to, Class: AssetNAS, Enrollment: EnrollmentImported},
			},
			Relationships: []TrustRelationship{
				{ID: "r1", FromAssetID: from, ToAssetID: to, Type: rel, Mitigated: mitigated},
			},
		}
		_, _ = AnalyzeCompromiseImpact(env, from, ImpactOptions{MaxDepth: 4, MaxAssets: 32})
		_ = SimulateCounterfactual(env, from, []CounterfactualChange{{Kind: ChangeRestrictAdminTrust, AssetID: from}})
	})
}

func makeSyntheticEnv(n int) Environment {
	now := time.Now().UTC()
	assets := make([]Asset, n)
	conns := make([]ConnectionRecord, 0, n)
	rels := make([]TrustRelationship, 0, n)
	segs := []NetworkSegment{
		{ID: "seg-srv", Zone: "server", Sensitive: true},
		{ID: "seg-iot", Zone: "iot", Untrusted: true},
	}
	for i := 0; i < n; i++ {
		seg := "seg-srv"
		cls := AssetLinuxServer
		enr := EnrollmentImported
		if i%5 == 0 {
			seg = "seg-iot"
			cls = AssetIoTDevice
			enr = EnrollmentUnverified
		}
		id := fmt.Sprintf("asset-%04d", i)
		assets[i] = Asset{ID: id, Class: cls, ClassificationState: ClassVerified, Enrollment: enr, Segments: []string{seg}, EvidenceSource: "bench", LastObserved: now}
		if i > 0 {
			prev := fmt.Sprintf("asset-%04d", i-1)
			conns = append(conns, ConnectionRecord{
				ID: fmt.Sprintf("c-%d", i), Kind: ConnHostToHost, SourceAssetID: prev, DestAssetID: id,
				Service: "https", DestPort: 443, State: ConnObserved, TransportSecurity: EvVerifiedStrong,
			})
			rels = append(rels, TrustRelationship{
				ID: fmt.Sprintf("r-%d", i), FromAssetID: prev, ToAssetID: id, Type: "depends_on", EvidenceSource: "bench",
			})
		}
	}
	return Environment{Schema: NetworkReportSchema, Mode: ModeOfflineCombined, GeneratedAt: now, Assets: assets, Segments: segs, Connections: conns, Relationships: rels}
}

func BenchmarkEnvironmentAnalysis10(b *testing.B)    { benchEnv(b, 10) }
func BenchmarkEnvironmentAnalysis100(b *testing.B)   { benchEnv(b, 100) }
func BenchmarkEnvironmentAnalysis500(b *testing.B)   { benchEnv(b, 500) }
func BenchmarkEnvironmentAnalysis1000(b *testing.B)  { benchEnv(b, 1000) }
func BenchmarkEnvironmentAnalysis10000(b *testing.B) { benchEnv(b, 10000) }

func benchEnv(b *testing.B, n int) {
	env := makeSyntheticEnv(n)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cp := cloneEnvironment(env)
		cp.InventorySummary = SummarizeInventory(cp.Assets, 72*time.Hour, cp.GeneratedAt)
		cp.SegmentationFindings = AnalyzeSegmentation(&cp)
		_, _ = AnalyzeCompromiseImpact(cp, "asset-0000", ImpactOptions{MaxDepth: 4, MaxAssets: 200})
		_ = SummarizePosture(cp, PostureFilter{})
	}
}
