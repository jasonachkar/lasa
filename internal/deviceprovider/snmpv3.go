package deviceprovider

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

type snmpRead func(context.Context, string, uint16, string, string, string) (snmpInventory, error)

// SNMPv3 collects read-only inventory using SNMPv3 authPriv. SET is never issued.
type SNMPv3 struct{ get snmpRead }

func (SNMPv3) ID() string { return "snmpv3-readonly" }
func (SNMPv3) Capabilities() Capability {
	return Capability{
		ID: "snmpv3-readonly", ReadOnly: true, RequiresAuthz: true,
		SupportedVersions: []string{"SNMPv3 authPriv SHA-256/AES-128"},
		PermissionNotes:   "Requires an SNMPv3 read-only user. Community strings and SNMPv1/v2c are rejected.",
		Limitations:       []string{"SNMP inventory cannot by itself prove firmware support status or configuration integrity."},
	}
}
func (SNMPv3) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetRouter, netsec.AssetFirewall, netsec.AssetNetworkSwitch, netsec.AssetWirelessAP, netsec.AssetPrinter, netsec.AssetNAS}
}
func (SNMPv3) SupportedEvidence() []string {
	return []string{"dev.inventory.sysdescr_present", "dev.inventory.sysservices", "dev.ipv4.forwarding"}
}
func (p SNMPv3) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p SNMPv3) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	user, err := credentialFromEnv(t.UsernameEnv)
	if err != nil {
		return Result{}, err
	}
	secret, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	host, port, err := snmpTarget(t.Origin)
	if err != nil {
		return Result{}, err
	}
	privacy := secret
	if t.PrivacyEnv != "" {
		privacy, err = credentialFromEnv(t.PrivacyEnv)
		if err != nil {
			return Result{}, err
		}
	}
	if len(secret) < 8 || len(privacy) < 8 || len(user) > 32 {
		return Result{}, fmt.Errorf("invalid SNMPv3 identity or passphrase length")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addr, err := (&netsec.SafeAPIClient{AllowedCIDRs: t.AllowedCIDRs, AllowLoopback: t.AllowLoopback, Resolver: t.Resolver}).PinManagementAddress(ctx, host)
	if err != nil {
		return Result{}, err
	}
	get := p.get
	if get == nil {
		get = liveSNMPGet
	}
	inv, err := get(ctx, addr.String(), port, user, secret, privacy)
	if err != nil || !inv.Present {
		return Result{}, fmt.Errorf("SNMPv3 inventory unavailable")
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: inv.observations(),
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.sysdescr_present", inv.Present, now, domain.SourceIntegration),
		},
		Limitations: []string{"SNMPv3 authPriv inventory was collected; firmware support remains unknown without vendor lifecycle evidence.", "Successful SNMPv3 collection does not prove that SNMPv1/v2c is disabled."},
	}
	if inv.Forwarding != nil {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.ipv4.forwarding", *inv.Forwarding, now, domain.SourceIntegration))
	}
	if inv.Services != nil {
		r := evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.sysservices", false, now, domain.SourceIntegration)
		r.Boolean = nil
		r.Count = inv.Services
		res.Evidence = append(res.Evidence, r)
	}
	return res, nil
}
func (p SNMPv3) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p SNMPv3) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (SNMPv3) Unsupported(op string) error {
	if strings.EqualFold(op, "set") || strings.EqualFold(op, "write") {
		return fmt.Errorf("SNMPv3 provider is read-only and refuses %s", op)
	}
	return fmt.Errorf("snmpv3-readonly does not support %s", op)
}

func snmpTarget(origin string) (string, uint16, error) {
	bad := fmt.Errorf("invalid SNMP management origin")
	if origin == "" || len(origin) > 512 || strings.ContainsAny(origin, "?#%\\") {
		return "", 0, bad
	}
	if !strings.Contains(origin, "://") {
		if ip := net.ParseIP(origin); ip != nil {
			return ip.String(), 161, nil
		}
		origin = "snmp://" + origin
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "snmp" || u.User != nil || u.Hostname() == "" || u.Path != "" || u.Opaque != "" || strings.HasSuffix(u.Host, ":") {
		return "", 0, bad
	}
	host := strings.ToLower(u.Hostname())
	if err := netsec.CheckManagementHost(host); err != nil {
		return "", 0, bad
	}
	if u.Port() == "" {
		return host, 161, nil
	}
	port, err := parseSNMPPort(u.Port())
	if err != nil {
		return "", 0, bad
	}
	return host, port, nil
}

func parseSNMPPort(portStr string) (uint16, error) {
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid SNMP port")
	}
	return uint16(p), nil
}

func liveSNMPGet(ctx context.Context, host string, port uint16, user, secret, privacy string) (snmpInventory, error) {
	if ctx.Err() != nil {
		return snmpInventory{}, ctx.Err()
	}
	params := &gosnmp.GoSNMP{
		Target: host, Context: ctx,
		Port:          port,
		Version:       gosnmp.Version3,
		Timeout:       5 * time.Second,
		Retries:       1,
		SecurityModel: gosnmp.UserSecurityModel,
		MsgFlags:      gosnmp.AuthPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{
			UserName:                 user,
			AuthenticationProtocol:   gosnmp.SHA256,
			AuthenticationPassphrase: secret,
			PrivacyProtocol:          gosnmp.AES,
			PrivacyPassphrase:        privacy,
		},
	}
	if net.ParseIP(host) == nil {
		return snmpInventory{}, fmt.Errorf("SNMP requires a pinned address")
	}
	if err := params.Connect(); err != nil {
		return snmpInventory{}, fmt.Errorf("SNMPv3 connection failed")
	}
	defer func() { _ = params.Close() }()
	conn := params.Conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	pkt, err := params.Get(snmpOIDs())
	if err != nil {
		return snmpInventory{}, fmt.Errorf("SNMPv3 GET failed")
	}
	return readSNMPInventory(pkt)
}

type snmpInventory struct {
	Present    bool
	Services   *uint32
	Forwarding *bool
}

func (inv snmpInventory) observations() map[string]string {
	out := map[string]string{"sysDescr_present": strconv.FormatBool(inv.Present)}
	if inv.Services != nil {
		out["sysServices"] = strconv.FormatUint(uint64(*inv.Services), 10)
	}
	if inv.Forwarding != nil {
		out["ipForwarding"] = strconv.FormatBool(*inv.Forwarding)
	}
	return out
}

// Only sysDescr presence, system service layers and IP forwarding state.
// The raw description and any other agent response fields stay out of results.
func snmpOIDs() []string {
	return []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.7.0", "1.3.6.1.2.1.4.1.0"}
}

func readSNMPInventory(pkt *gosnmp.SnmpPacket) (snmpInventory, error) {
	oids := snmpOIDs()
	bad := fmt.Errorf("invalid authenticated SNMPv3 inventory")
	if pkt == nil || pkt.Version != gosnmp.Version3 || pkt.SecurityModel != gosnmp.UserSecurityModel ||
		pkt.MsgFlags&gosnmp.AuthPriv != gosnmp.AuthPriv || pkt.PDUType != gosnmp.GetResponse ||
		pkt.Error != gosnmp.NoError || pkt.ErrorIndex != 0 || len(pkt.Variables) != len(oids) {
		return snmpInventory{}, bad
	}
	var inv snmpInventory
	for i, v := range pkt.Variables {
		if strings.TrimPrefix(v.Name, ".") != oids[i] {
			return snmpInventory{}, bad
		}
		if i == 0 {
			data, ok := v.Value.([]byte)
			if !ok || v.Type != gosnmp.OctetString || len(data) == 0 || len(data) > 255 {
				return snmpInventory{}, bad
			}
			inv.Present = true
			continue
		}
		if v.Type == gosnmp.NoSuchInstance || v.Type == gosnmp.NoSuchObject {
			continue
		}
		n, ok := v.Value.(int)
		if v.Type != gosnmp.Integer || !ok || n < 0 || n > 127 {
			return snmpInventory{}, bad
		}
		if i == 1 {
			inv.Services = new(uint32(n))
			continue
		}
		if n != 1 && n != 2 {
			return snmpInventory{}, bad
		}
		inv.Forwarding = new(n == 1)
	}
	return inv, nil
}
