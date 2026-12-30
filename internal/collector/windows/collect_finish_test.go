package windows

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/collector"
)

func TestAllWindowsCollectorsFinalizeCoverageOnRefusedReads(t *testing.T) {
	p := denied{}
	for _, c := range []collector.Collector{
		PlatformBootCollector{Provider: p, HostID: "h"},
		AuthAccountsCollector{Provider: p, HostID: "h"},
		DefenderExecAuditCollector{Provider: p, HostID: "h"},
		NetworkRemoteTLSCollector{Provider: p, HostID: "h"},
		PersistenceIntegritySSHCollector{Provider: p, HostID: "h"},
		WritableResourceCollector{Provider: p, HostID: "h"},
		HardeningStorageServicesCollector{Provider: p, HostID: "h"},
		WorkstationPolicyStorageCollector{Provider: p, HostID: "h"},
		WorkloadsVirtAccountsCollector{Provider: p, HostID: "h"},
		ExtendedHardeningCollector{Provider: p, HostID: "h"},
		V4Collector{Provider: p, HostID: "h"},
		VulnerabilityCollector{Provider: p, HostID: "h"},
	} {
		b := c.Collect(context.Background())
		id := c.Descriptor().ID
		if b.Coverage.Completed.IsZero() {
			t.Errorf("%s: Coverage.Completed is zero; collector.Finish did not update returned batch", id)
		}
		if b.Coverage.Inconclusive == 0 {
			t.Errorf("%s: expected Inconclusive > 0 when every read is refused, got %+v", id, b.Coverage)
		}
		if b.Coverage.Complete {
			t.Errorf("%s: expected Complete == false when Inconclusive=%d, got %+v", id, b.Coverage.Inconclusive, b.Coverage)
		}
	}
}
