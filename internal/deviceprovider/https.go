package deviceprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

// HTTPSInventory is a generic authorized read-only HTTPS inventory collector.
type HTTPSInventory struct {
	id      string
	classes []netsec.AssetClass
	path    string
}

func (p HTTPSInventory) ID() string {
	if p.id == "" {
		return "https-readonly"
	}
	return p.id
}
func (p HTTPSInventory) Capabilities() Capability {
	return Capability{ID: p.ID(), ReadOnly: true, RequiresAuthz: true, PermissionNotes: "Requires an explicitly authorized HTTPS origin and read-only credential.", Limitations: []string{"Generic HTTPS inventory does not claim full vendor configuration coverage."}}
}
func (p HTTPSInventory) SupportedClasses() []netsec.AssetClass { return p.classes }
func (p HTTPSInventory) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.inventory.api_reachable"}
}
func (p HTTPSInventory) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p HTTPSInventory) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	path := p.path
	if path == "" {
		path = "/"
	}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	raw, err := getJSON(ctx, t, path, header)
	if err != nil {
		return Result{}, err
	}
	if len(raw) > maxProviderBytes {
		return Result{}, fmt.Errorf("device response exceeded provider budget")
	}
	now := time.Now().UTC()
	res := Result{
		ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now,
		Observations: map[string]string{"bytes": fmt.Sprintf("%d", len(raw))},
		Evidence: []domain.EvidenceRecord{
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", strings.HasPrefix(t.Origin, "https://"), now, domain.SourceIntegration),
			evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
		},
	}
	_ = json.Unmarshal(raw, &map[string]any{})
	return res, nil
}
func (p HTTPSInventory) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p HTTPSInventory) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: t.Origin != "", Status: "configured"}
}
func (p HTTPSInventory) Unsupported(op string) error {
	return fmt.Errorf("%s does not support %s", p.ID(), op)
}

// OPNsense collects documented read-only firmware and interface inventory.
type OPNsense struct{}

func (OPNsense) ID() string { return "opnsense-api" }
func (OPNsense) Capabilities() Capability {
	return Capability{ID: "opnsense-api", ReadOnly: true, RequiresAuthz: true, SupportedVersions: []string{"OPNsense API key/secret over HTTPS"}, PermissionNotes: "Requires a read-only API key. Documented GET paths: /api/core/firmware/info, /api/syslog/settings/get, /api/unbound/settings/get.", Limitations: []string{"Firmware version and update status do not establish vendor support. Untested firmware branches remain unknown."}}
}
func (OPNsense) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetFirewall, netsec.AssetRouter}
}
func (OPNsense) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.logging.remote_enabled", "dev.dns.open_resolver_disabled"}
}
func (p OPNsense) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p OPNsense) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p OPNsense) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (OPNsense) Unsupported(op string) error {
	return fmt.Errorf("opnsense-api does not support %s", op)
}

// MikroTik collects RouterOS REST read-only system resource inventory.
type MikroTik struct{}

func (MikroTik) ID() string { return "mikrotik-rest" }
func (MikroTik) Capabilities() Capability {
	return Capability{ID: "mikrotik-rest", ReadOnly: true, RequiresAuthz: true, SupportedVersions: []string{"RouterOS REST /rest/system/resource", "RouterOS REST /rest/ip/service"}, PermissionNotes: "Requires a read-only RouterOS user over HTTPS.", Limitations: []string{"REST inventory does not evaluate firewall filter rules unless separately imported. Version strings do not establish firmware support."}}
}
func (MikroTik) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetRouter, netsec.AssetWirelessAP}
}
func (MikroTik) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.snmp.legacy_disabled", "dev.dns.open_resolver_disabled", "dev.logging.remote_enabled", "dev.inventory.api_reachable"}
}
func (p MikroTik) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p MikroTik) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p MikroTik) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (MikroTik) Unsupported(op string) error {
	return fmt.Errorf("mikrotik-rest does not support %s", op)
}

// UniFi collects authorized UniFi Network API health using a pre-issued API key.
type UniFi struct{}

func (UniFi) ID() string { return "unifi-api" }
func (UniFi) Capabilities() Capability {
	return Capability{ID: "unifi-api", ReadOnly: true, RequiresAuthz: true, SupportedVersions: []string{"UniFi OS API key GET"}, PermissionNotes: "Uses a pre-issued API key. Interactive login POST is not performed.", Limitations: []string{"Controller login flows that require POST are unsupported; supply an API key."}}
}
func (UniFi) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetWirelessAP, netsec.AssetNetworkSwitch, netsec.AssetRouter}
}
func (UniFi) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.inventory.api_reachable"}
}
func (p UniFi) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p UniFi) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("X-API-KEY", token)
	if _, err := getJSON(ctx, t, "/proxy/network/integration/v1/sites", header); err != nil {
		return Result{}, err
	}
	now := time.Now().UTC()
	return Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now, Evidence: []domain.EvidenceRecord{
		evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", true, now, domain.SourceIntegration),
		evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
	}}, nil
}
func (p UniFi) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p UniFi) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (UniFi) Unsupported(op string) error { return fmt.Errorf("unifi-api does not support %s", op) }

// Proxmox collects read-only version inventory.
type Proxmox struct{}

func (Proxmox) ID() string { return "proxmox-api" }
func (Proxmox) Capabilities() Capability {
	return Capability{ID: "proxmox-api", ReadOnly: true, RequiresAuthz: true, SupportedVersions: []string{"Proxmox VE API /api2/json/version"}, PermissionNotes: "Requires a read-only API token.", Limitations: []string{"Guest disk contents are never read."}}
}
func (Proxmox) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetHypervisor}
}
func (Proxmox) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.inventory.api_reachable"}
}
func (p Proxmox) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p Proxmox) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p Proxmox) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (Proxmox) Unsupported(op string) error { return fmt.Errorf("proxmox-api does not support %s", op) }

// VSphere collects read-only appliance version inventory with a pre-issued session or token.
type VSphere struct{}

func (VSphere) ID() string { return "vsphere-api" }
func (VSphere) Capabilities() Capability {
	return Capability{ID: "vsphere-api", ReadOnly: true, RequiresAuthz: true, SupportedVersions: []string{"vSphere REST /api/appliance/system/version"}, PermissionNotes: "Requires a pre-issued session token. Session-creating POST is not performed.", Limitations: []string{"VM guest memory and disks are never inspected."}}
}
func (VSphere) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetHypervisor}
}
func (VSphere) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.inventory.api_reachable"}
}
func (p VSphere) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p VSphere) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("vmware-api-session-id", token)
	if _, err := getJSON(ctx, t, "/api/appliance/system/version", header); err != nil {
		return Result{}, err
	}
	now := time.Now().UTC()
	return Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now, Evidence: []domain.EvidenceRecord{
		evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", true, now, domain.SourceIntegration),
		evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration),
	}}, nil
}
func (p VSphere) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p VSphere) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (VSphere) Unsupported(op string) error { return fmt.Errorf("vsphere-api does not support %s", op) }

// PrinterHTTPS collects authenticated printer management status over HTTPS GET.
type PrinterHTTPS struct{}

func (PrinterHTTPS) ID() string { return "printer-https" }
func (PrinterHTTPS) Capabilities() Capability {
	return Capability{ID: "printer-https", ReadOnly: true, RequiresAuthz: true, SupportedVersions: []string{"HTTPS GET management status"}, PermissionNotes: "Never reads print jobs or address books.", Limitations: []string{"IPP POST operations are unsupported."}}
}
func (PrinterHTTPS) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetPrinter}
}
func (PrinterHTTPS) SupportedEvidence() []string {
	return []string{"dev.mgmt.encrypted_only", "dev.printer.legacy_protocols_disabled"}
}
func (p PrinterHTTPS) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p PrinterHTTPS) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p PrinterHTTPS) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: true, Status: "configured"}
}
func (PrinterHTTPS) Unsupported(op string) error {
	return fmt.Errorf("printer-https does not support %s", op)
}

func observeInventory(raw []byte) map[string]string {
	out := map[string]string{}
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		if len(raw) > 0 {
			out["response_bytes"] = fmt.Sprintf("%d", len(raw))
		}
		return out
	}
	for _, key := range []string{"version", "Version", "product_version", "firmware", "board-name", "architecture"} {
		if v, ok := payload[key]; ok {
			out[key] = fmt.Sprint(v)
		}
	}
	if data, ok := payload["data"].(map[string]any); ok {
		if v, ok := data["version"]; ok {
			out["version"] = fmt.Sprint(v)
		}
	}
	return out
}

func basicAuthHeader(user, secret string) string {
	req, _ := http.NewRequest(http.MethodGet, "https://localhost", nil)
	req.SetBasicAuth(user, secret)
	return req.Header.Get("Authorization")
}
