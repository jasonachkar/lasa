package netsec

import (
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

// DeviceCapability describes which defensive assessment operations are genuinely
// supported for an asset class without active exploitation or unauthorized access.
type DeviceCapability struct {
	Class                  AssetClass `json:"class"`
	PassiveInventory       bool       `json:"passive_inventory"`
	OfflineConfigImport    bool       `json:"offline_config_import"`
	AuthorizedReadOnlyAPI  bool       `json:"authorized_read_only_api"`
	LocalAgentSupported    bool       `json:"local_agent_supported"`
	SNMPv3ReadOnlyOptional bool       `json:"snmpv3_readonly_optional"`
	ApplicableControls     int        `json:"applicable_controls"`
	Notes                  string     `json:"notes"`
}

// DeviceControlResult records one device-specific control evaluation with
// explicit provenance and honest UNKNOWN when only passive metadata exists.
type DeviceControlResult struct {
	AssetID     string               `json:"asset_id"`
	ControlID   string               `json:"control_id"`
	Category    string               `json:"category"`
	Domain      string               `json:"domain"`
	Severity    string               `json:"severity"`
	Title       string               `json:"title"`
	Status      domain.ControlStatus `json:"status"`
	ReasonCode  domain.ReasonCode    `json:"reason_code,omitempty"`
	Reason      string               `json:"reason"`
	Remediation string               `json:"remediation"`
	Evidence    string               `json:"evidence,omitempty"`
}

// DeviceCapabilityMatrix returns the honest supported capability profile for
// each network, appliance, virtualization, and unmanaged asset class.
func DeviceCapabilityMatrix() []DeviceCapability {
	counts := map[AssetClass]int{}
	for _, c := range controlspec.NetworkDeviceControls {
		counts[AssetClass(c.DeviceClass)]++
	}
	return []DeviceCapability{
		{AssetLinuxServer, true, true, false, true, false, 0, "Full native LASA host agent assessment (935 controls)."},
		{AssetLinuxWorkstation, true, true, false, true, false, 0, "Full native LASA host agent assessment (935 controls)."},
		{AssetWindowsServer, true, true, false, true, false, 0, "Full native LASA host agent assessment (1,058 controls)."},
		{AssetWindowsWorkstation, true, true, false, true, false, 0, "Full native LASA host agent assessment (1,058 controls)."},
		{AssetMacOSWorkstation, true, true, false, true, false, 0, "Full native LASA host agent assessment (762 controls)."},
		{AssetRouter, true, true, true, false, true, counts[AssetRouter], "Requires imported config or authorized read-only API/SNMPv3; passive metadata alone cannot verify posture."},
		{AssetFirewall, true, true, true, false, true, counts[AssetFirewall], "Requires imported policy export or authorized read-only API."},
		{AssetNetworkSwitch, true, true, true, false, true, counts[AssetNetworkSwitch], "Requires imported config or authorized read-only API/SNMPv3."},
		{AssetWirelessAP, true, true, true, false, true, counts[AssetWirelessAP], "Requires controller API or imported wireless configuration."},
		{AssetPrinter, true, true, true, false, true, counts[AssetPrinter], "Assesses firmware/protocols/segmentation only; never reads print jobs or address books."},
		{AssetNAS, true, true, true, false, true, counts[AssetNAS], "Assesses share policy/SMB3/snapshots/audit only; never reads customer files."},
		{AssetHypervisor, true, true, true, false, false, counts[AssetHypervisor], "Requires authorized hypervisor API or imported inventory export."},
		{AssetIoTDevice, true, true, false, false, false, counts[AssetIoTDevice], "Limited to placement/firmware/exposure metadata and advisories; never claims deep assessment."},
		{AssetUnmanaged, true, false, false, false, false, 0, "Inventoried as unverified only; never actively scanned or enrolled automatically."},
	}
}

// AssessDeviceControls evaluates applicable device-specific controls strictly
// from authorized device evidence. Missing evidence always returns UNKNOWN.
func AssessDeviceControls(a Asset) []DeviceControlResult {
	var out []DeviceControlResult
	for _, sp := range controlspec.NetworkDeviceControls {
		if AssetClass(sp.DeviceClass) != a.Class {
			continue
		}
		res := DeviceControlResult{
			AssetID:     a.ID,
			ControlID:   sp.ID,
			Category:    string(sp.Category),
			Domain:      sp.Domain,
			Severity:    sp.Severity,
			Title:       sp.Title,
			Remediation: sp.Remediation,
		}
		val, ok := a.DeviceEvidence[sp.EvidenceKey]
		if !ok || strings.TrimSpace(val) == "" {
			res.Status = domain.ControlUnknown
			res.ReasonCode = domain.ReasonMissingEvidence
			res.Reason = "authorized device evidence missing for " + sp.EvidenceKey + " (passive discovery alone cannot verify)"
			out = append(out, res)
			continue
		}
		v := strings.ToLower(strings.TrimSpace(val))
		// Defense-in-depth: never leak raw secret strings into device results.
		if domain.IsSensitiveKey(sp.EvidenceKey) {
			v = domain.PresenceState(v != "" && v != "false" && v != "absent")
		}
		res.Evidence = sp.EvidenceKey + "=" + v
		want := strings.ToLower(sp.Want)
		if v == want {
			res.Status = domain.ControlPass
			res.ReasonCode = domain.ReasonOK
			res.Reason = "verified authorized device evidence satisfies expected condition"
		} else if (sp.Eval == controlspec.EvalBool) && v != "true" && v != "false" {
			res.Status = domain.ControlUnknown
			res.ReasonCode = domain.ReasonParseError
			res.Reason = "non-boolean evidence value for " + sp.EvidenceKey
		} else {
			res.Status = domain.ControlFail
			res.Reason = "observed " + res.Evidence + " violates expected " + want
		}
		out = append(out, res)
	}
	return out
}
