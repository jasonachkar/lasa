package deviceprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/storage"
)

// OpenWrtImport parses an offline OpenWrt configuration export.
type OpenWrtImport struct{}

func (OpenWrtImport) ID() string { return "openwrt-offline" }
func (OpenWrtImport) Capabilities() Capability {
	return Capability{ID: "openwrt-offline", ReadOnly: true, RequiresAuthz: true, OfflineImport: true, SupportedVersions: []string{"OpenWrt UCI export"}, PermissionNotes: "Reads an administrator-supplied configuration export.", Limitations: []string{"Wireless keys and passwords are never retained."}}
}
func (OpenWrtImport) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetRouter, netsec.AssetWirelessAP, netsec.AssetFirewall}
}
func (OpenWrtImport) SupportedEvidence() []string {
	return []string{"dev.wifi.strong_security", "dev.mgmt.encrypted_only", "dev.guest.isolated"}
}
func (p OpenWrtImport) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p OpenWrtImport) Collect(_ context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	raw, err := storage.Read(t.ImportPath, maxProviderBytes)
	if err != nil {
		return Result{}, fmt.Errorf("OpenWrt export is unreadable")
	}
	text := string(raw)
	if containsSecretMaterial(text) {
		text = redactSecrets(text)
	}
	now := time.Now().UTC()
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now, Observations: map[string]string{}}
	enc := uciOption(text, "encryption")
	if enc != "" {
		strong := enc == "sae" || enc == "sae-mixed" || enc == "psk2" || enc == "wpa2" || enc == "wpa3"
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.wifi.strong_security", strong, now, domain.SourceOffline))
		res.Observations["encryption"] = enc
	}
	if strings.Contains(text, "config dropbear") {
		telnetEnabled := strings.Contains(text, "config telnet") && strings.Contains(text, "option enable '1'")
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", !telnetEnabled, now, domain.SourceOffline))
	}
	if guest := uciOption(text, "isolate"); guest != "" {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.guest.isolated", guest == "1", now, domain.SourceOffline))
	}
	if len(res.Evidence) == 0 {
		res.Limitations = append(res.Limitations, "OpenWrt export did not contain recognized wireless, management or isolation options.")
	}
	res.Limitations = append(res.Limitations, "Offline imports remain unverified until independently authenticated.")
	return res, nil
}
func (p OpenWrtImport) Normalize(r Result) ([]domain.EvidenceRecord, error) { return r.Evidence, nil }
func (p OpenWrtImport) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: t.ImportPath != "", Status: "configured"}
}
func (OpenWrtImport) Unsupported(op string) error {
	return fmt.Errorf("openwrt-offline does not support %s", op)
}

// StructuredImport parses a bounded JSON evidence document for routers, switches, firewalls and NAS devices.
type StructuredImport struct{}

func (StructuredImport) ID() string { return "structured-config-import" }
func (StructuredImport) Capabilities() Capability {
	return Capability{ID: "structured-config-import", ReadOnly: true, RequiresAuthz: true, OfflineImport: true, SupportedVersions: []string{"lasa.device.config/v1"}, Limitations: []string{"Imported booleans are not verified PASS values without a receipt."}}
}
func (StructuredImport) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetRouter, netsec.AssetFirewall, netsec.AssetNetworkSwitch, netsec.AssetNAS, netsec.AssetWirelessAP}
}
func (StructuredImport) SupportedEvidence() []string {
	return []string{"dev.fw.default_deny_inbound", "dev.mgmt.encrypted_only", "dev.guest.isolated"}
}
func (p StructuredImport) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p StructuredImport) Collect(_ context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	raw, err := storage.Read(t.ImportPath, maxProviderBytes)
	if err != nil {
		return Result{}, fmt.Errorf("structured config import is unreadable")
	}
	var doc struct {
		Schema   string          `json:"schema"`
		AssetID  string          `json:"asset_id"`
		Settings map[string]bool `json:"settings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Result{}, fmt.Errorf("structured config import is malformed")
	}
	if doc.Schema != "lasa.device.config/v1" {
		return Result{}, fmt.Errorf("unsupported structured config schema")
	}
	if doc.AssetID != "" && doc.AssetID != t.AssetID {
		return Result{}, fmt.Errorf("structured config asset identity mismatch")
	}
	now := time.Now().UTC()
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now}
	for _, key := range p.SupportedEvidence() {
		if v, ok := doc.Settings[key]; ok {
			res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, key, v, now, domain.SourceOffline))
		}
	}
	res.Limitations = append(res.Limitations, "Structured imports remain unverified offline evidence.")
	return res, nil
}
func (p StructuredImport) Normalize(r Result) ([]domain.EvidenceRecord, error) {
	return r.Evidence, nil
}
func (p StructuredImport) Health(_ context.Context, t Target) Health {
	if err := p.Authorize(t); err != nil {
		return Health{Status: "unauthorized", Details: err.Error()}
	}
	return Health{OK: t.ImportPath != "", Status: "configured"}
}
func (StructuredImport) Unsupported(op string) error {
	return fmt.Errorf("structured-config-import does not support %s", op)
}

func uciOption(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		prefix := "option " + key + " "
		if strings.HasPrefix(line, prefix) {
			return strings.Trim(strings.TrimPrefix(line, prefix), "'\"")
		}
	}
	return ""
}

func containsSecretMaterial(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "option key ") || strings.Contains(low, "password") || strings.Contains(low, "option secret")
}

func redactSecrets(text string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(low, "option key ") || strings.Contains(low, "password") || strings.HasPrefix(low, "option secret") {
			out = append(out, "option redacted 'present'")
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
