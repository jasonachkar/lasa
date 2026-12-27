package deviceprovider

import (
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestSNMPReadsOnlyValidAuthenticatedInventory(t *testing.T) {
	good := func() *gosnmp.SnmpPacket {
		return &gosnmp.SnmpPacket{Version: gosnmp.Version3, MsgFlags: gosnmp.AuthPriv, SecurityModel: gosnmp.UserSecurityModel, PDUType: gosnmp.GetResponse,
			Variables: []gosnmp.SnmpPDU{
				{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: []byte("DoNotRetainBrand147")},
				{Name: ".1.3.6.1.2.1.1.7.0", Type: gosnmp.Integer, Value: 72},
				{Name: ".1.3.6.1.2.1.4.1.0", Type: gosnmp.Integer, Value: 2},
			}}
	}
	v, err := readSNMPInventory(good())
	if err != nil || v.Forwarding == nil || *v.Forwarding || v.Services == nil || *v.Services != 72 {
		t.Fatalf("missing inventory fields %v", err)
	}
	if strings.Contains(stringify(Result{Observations: v.observations()}), "DoNotRetainBrand147") {
		t.Fatal("raw sysDescr persisted")
	}
	for _, bad := range []func(*gosnmp.SnmpPacket){
		func(pkt *gosnmp.SnmpPacket) { pkt.MsgFlags = gosnmp.AuthNoPriv },
		func(pkt *gosnmp.SnmpPacket) { pkt.SecurityModel = 0 },
		func(pkt *gosnmp.SnmpPacket) { pkt.Error = gosnmp.NoAccess },
		func(pkt *gosnmp.SnmpPacket) { pkt.Variables[0].Type = gosnmp.NoSuchObject },
		func(pkt *gosnmp.SnmpPacket) { pkt.Variables[2].Value = 3 },
		func(pkt *gosnmp.SnmpPacket) { pkt.Variables[0].Name = ".1" },
		func(pkt *gosnmp.SnmpPacket) { pkt.Variables = pkt.Variables[:1] },
		func(pkt *gosnmp.SnmpPacket) { pkt.Variables[1].Value = -2 },
	} {
		pkt := good()
		bad(pkt)
		if _, err := readSNMPInventory(pkt); err == nil {
			t.Error("accepted invalid inventory")
		}
	}
	unknown := good()
	unknown.Variables[2].Type = gosnmp.NoSuchInstance
	if v, err := readSNMPInventory(unknown); err != nil || v.Forwarding != nil {
		t.Fatal("inaccessible forwarding policy should stay unknown")
	}
}
