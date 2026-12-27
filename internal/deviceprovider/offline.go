package deviceprovider

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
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
	return []string{"dev.wifi.strong_security", "dev.mgmt.encrypted_only"}
}
func (p OpenWrtImport) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p OpenWrtImport) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	raw, err := storage.Read(t.ImportPath, maxProviderBytes)
	if err != nil {
		return Result{}, fmt.Errorf("OpenWrt export is unreadable")
	}
	// Import time is not evidence of when a setting was measured.
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID}
	wifi, telnet := readUCISecurity(raw)
	if wifi != nil && t.Class == netsec.AssetWirelessAP {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.wifi.strong_security", *wifi, time.Time{}, domain.SourceOffline))
	}
	if telnet && (t.Class == netsec.AssetFirewall || t.Class == netsec.AssetRouter) {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.mgmt.encrypted_only", false, time.Time{}, domain.SourceOffline))
	}
	if len(res.Evidence) == 0 {
		res.Limitations = append(res.Limitations, "OpenWrt export lacked conclusive supported wireless or management settings.")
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
	return Capability{ID: "structured-config-import", ReadOnly: true, RequiresAuthz: true, OfflineImport: true, SupportedVersions: []string{"lasa.device.config/v1"}, Limitations: []string{"Signed evidence is required to verify a result."}}
}
func (StructuredImport) SupportedClasses() []netsec.AssetClass {
	return []netsec.AssetClass{netsec.AssetRouter, netsec.AssetFirewall, netsec.AssetNetworkSwitch, netsec.AssetNAS, netsec.AssetWirelessAP}
}
func (StructuredImport) SupportedEvidence() []string {
	keys := map[string]bool{}
	for _, s := range controlspec.NetworkDeviceControls {
		if slices.Contains((StructuredImport{}).SupportedClasses(), netsec.AssetClass(s.DeviceClass)) {
			keys[s.EvidenceKey] = true
		}
	}
	return slices.Sorted(maps.Keys(keys))
}
func (p StructuredImport) Authorize(t Target) error {
	return authorizeTarget(t, p.SupportedClasses(), time.Now().UTC())
}
func (p StructuredImport) Collect(ctx context.Context, t Target) (Result, error) {
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	raw, err := storage.Read(t.ImportPath, maxProviderBytes)
	if err != nil {
		return Result{}, fmt.Errorf("structured config import is unreadable")
	}
	var doc struct {
		Schema   string                     `json:"schema"`
		AssetID  string                     `json:"asset_id"`
		Settings map[string]json.RawMessage `json:"settings"`
	}
	if err := jsonv2.Unmarshal(raw, &doc, jsonv2.RejectUnknownMembers(true)); err != nil || len(doc.Settings) == 0 || len(doc.Settings) > netsec.MaxDeviceEvidence {
		return Result{}, fmt.Errorf("structured config import is malformed")
	}
	if doc.Schema != "lasa.device.config/v1" {
		return Result{}, fmt.Errorf("unsupported structured config schema")
	}
	if doc.AssetID != t.AssetID {
		return Result{}, fmt.Errorf("structured config asset identity mismatch")
	}
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID}
	for _, key := range slices.Sorted(maps.Keys(doc.Settings)) {
		rec := evidenceRecord(t.AssetID, p.ID(), t.Scope, key, false, time.Time{}, domain.SourceOffline)
		value := doc.Settings[key]
		spec, ok := netsec.DeviceProperty(t.Class, key)
		if !ok || bytes.Equal(value, []byte("null")) {
			return Result{}, fmt.Errorf("unsupported, missing or inapplicable device setting")
		}
		switch spec.Eval {
		case controlspec.EvalBool:
			if err := jsonv2.Unmarshal(value, rec.Boolean); err != nil {
				return Result{}, fmt.Errorf("device setting requires a boolean")
			}
		case controlspec.EvalEq:
			rec.Boolean = nil
			rec.Count = new(uint32)
			if spec.Want != "0" || jsonv2.Unmarshal(value, rec.Count) != nil {
				return Result{}, fmt.Errorf("device setting requires an unsigned count")
			}
		default:
			return Result{}, fmt.Errorf("unsupported device setting type")
		}
		res.Evidence = append(res.Evidence, rec)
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
