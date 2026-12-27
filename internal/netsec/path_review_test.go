package netsec

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestLoopbackListenerIsNotUpstreamExposure(t *testing.T) {
	s := domain.Snapshot{Host: domain.Host{ID: "h", OS: "linux"}, Sockets: []domain.Socket{
		{Protocol: "tcp", Address: "127.0.0.1", Port: 5432, State: "LISTEN"},
		{Protocol: "tcp6", Address: "::1", Port: 631, State: "LISTEN"},
		{Protocol: "tcp", Address: "0.0.0.0", Port: 22, State: "LISTEN"},
	}}
	env := BuildLocalPassiveEnvironment(s, time.Now())
	if len(env.Connections) != 1 || env.Connections[0].DestPort != 22 {
		t.Fatalf("connections: %+v", env.Connections)
	}
}

func TestHostIdentityControlIgnoresNetworkDevices(t *testing.T) {
	start := CrossAssetResult{Status: domain.ControlUnknown}
	got := identityControl(start, []Asset{{ID: "h1", Class: AssetLinuxServer, StableHostID: "1"}, {ID: "r1", Class: AssetRouter}})
	if got.Status != domain.ControlPass {
		t.Fatalf("host plus router: %s", got.Status)
	}
	if got = identityControl(start, []Asset{{ID: "r1", Class: AssetRouter}}); got.Status != domain.ControlNotApplicable {
		t.Fatalf("devices only: %s", got.Status)
	}
	for _, class := range []AssetClass{AssetLinuxServer, AssetVirtualMachine, AssetUnmanaged} {
		if got = identityControl(start, []Asset{{ID: "x", Class: class}}); got.Status != domain.ControlUnknown {
			t.Fatalf("%s without identity: %s", class, got.Status)
		}
	}
}

func TestCounterfactualFiltersMatchOnlyTheSelectedAssets(t *testing.T) {
	env := Environment{GeneratedAt: time.Now().UTC(), Assets: []Asset{{ID: "a"}, {ID: "b"}},
		Relationships: []TrustRelationship{{ID: "r1", FromAssetID: "a", ToAssetID: "b", Type: "depends_on"}},
		Connections: []ConnectionRecord{
			{ID: "c1", SourceAssetID: "a", DestAssetID: "b", DestPort: 23, Service: "telnet", State: ConnObserved},
			{ID: "c2", SourceAssetID: "b", DestAssetID: "a", DestPort: 23, Service: "telnet", State: ConnObserved},
		}}
	after := applyChanges(cloneEnvironment(env), []CounterfactualChange{{Kind: ChangeRequireStrongCrypto, TargetID: "b"}, {Kind: ChangeRestrictAdminTrust}})
	if after.Connections[0].TransportSecurity != EvVerifiedStrong || after.Connections[1].TransportSecurity == EvVerifiedStrong {
		t.Fatalf("target filter ignored: %+v", after.Connections)
	}
	if after.Relationships[0].Mitigated {
		t.Fatal("restricting admin trust changed a dependency relationship")
	}
}
