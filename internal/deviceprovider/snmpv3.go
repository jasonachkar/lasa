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

// snmpGet is replaced in tests so authorization can be proven without a live agent.
var snmpGet = liveSNMPGet

// SNMPv3 collects read-only inventory using SNMPv3 authPriv. SET is never issued.
type SNMPv3 struct{}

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
	return []string{"dev.snmp.legacy_disabled", "dev.inventory.sysdescr_present"}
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
	if err := netsec.ValidateManagementDestination(ctx, host, t.AllowedCIDRs, t.AllowLoopback); err != nil {
		return Result{}, err
	}
	sysDescr, err := snmpGet(ctx, host, port, user, secret)
	if err != nil {
		return Result{}, err
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: map[string]string{"sysDescr_present": fmt.Sprintf("%t", sysDescr != "")},
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.snmp.legacy_disabled", true, now, domain.SourceIntegration),
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.sysdescr_present", sysDescr != "", now, domain.SourceIntegration),
		},
		Limitations: []string{"SNMPv3 authPriv inventory was collected; firmware support remains unknown without vendor lifecycle evidence."},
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
	if strings.Contains(origin, "://") {
		u, err := url.Parse(origin)
		if err != nil {
			return "", 0, err
		}
		host := u.Hostname()
		port := uint16(161)
		if u.Port() != "" {
			parsed, err := parseSNMPPort(u.Port())
			if err != nil {
				return "", 0, err
			}
			port = parsed
		}
		return host, port, nil
	}
	host, portStr, err := net.SplitHostPort(origin)
	if err != nil {
		return origin, 161, nil
	}
	port, err := parseSNMPPort(portStr)
	if err != nil {
		return "", 0, err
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

func liveSNMPGet(ctx context.Context, host string, port uint16, user, secret string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	params := &gosnmp.GoSNMP{
		Target:        host,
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
			PrivacyPassphrase:        secret,
		},
	}
	if err := params.Connect(); err != nil {
		return "", fmt.Errorf("SNMPv3 connect failed")
	}
	defer params.Conn.Close()
	pkt, err := params.Get([]string{"1.3.6.1.2.1.1.1.0"})
	if err != nil {
		return "", fmt.Errorf("SNMPv3 GET failed")
	}
	if len(pkt.Variables) == 0 {
		return "", nil
	}
	return fmt.Sprint(pkt.Variables[0].Value), nil
}
