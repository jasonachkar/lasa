package netsec

import (
	"slices"
	"strconv"
	"strings"
	"time"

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
	EvidenceIDs  []string                  `json:"evidence_ids,omitempty"`
	Verification domain.VerificationStatus `json:"verification"`
	AssetID      string                    `json:"asset_id"`
	ControlID    string                    `json:"control_id"`
	Category     string                    `json:"category"`
	Domain       string                    `json:"domain"`
	Severity     string                    `json:"severity"`
	Title        string                    `json:"title"`
	Status       domain.ControlStatus      `json:"status"`
	ReasonCode   domain.ReasonCode         `json:"reason_code,omitempty"`
	Reason       string                    `json:"reason"`
	Remediation  string                    `json:"remediation"`
	Evidence     string                    `json:"evidence,omitempty"`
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

// AssessDeviceControls evaluates fresh evidence against a local verification
// receipt. Legacy string maps remain informational, even if their source
// field asserts enrollment or authentication.
func AssessDeviceControls(a Asset) []DeviceControlResult {
	return AssessDeviceControlsAt(a, time.Now().UTC())
}

func AssessDeviceControlsAt(a Asset, now time.Time) []DeviceControlResult {
	byKey := make(map[string][]domain.EvidenceRecord)
	seen := map[string]bool{}
	broken := len(a.Evidence) > MaxDeviceEvidence || len(a.receipts) > 0 && len(a.receipts) != len(a.Evidence)
	if !broken {
		for _, r := range a.Evidence {
			if seen[r.ID] {
				broken = true
			}
			seen[r.ID] = true
			byKey[r.Key] = append(byKey[r.Key], r)
		}
	}
	var out []DeviceControlResult
	for _, sp := range controlspec.NetworkDeviceControls {
		if AssetClass(sp.DeviceClass) != a.Class {
			continue
		}
		res := DeviceControlResult{
			AssetID: a.ID, ControlID: sp.ID, Category: string(sp.Category), Domain: sp.Domain,
			Severity: sp.Severity, Title: sp.Title, Remediation: sp.Remediation,
			Status: domain.ControlUnknown, Verification: domain.Unverified,
			ReasonCode: domain.ReasonMissingEvidence, Reason: "Collect fresh authorized evidence for " + sp.EvidenceKey + ".",
		}
		claims := byKey[sp.EvidenceKey]
		switch {
		case broken:
			res.incomplete(domain.ReasonIntegrityInvalid)
		case len(claims) > 0:
			res.evaluate(a, sp, claims, now)
		case a.DeviceEvidence[sp.EvidenceKey] != "":
			res.incomplete(domain.ReasonUnauthenticated)
		}
		out = append(out, res)
	}
	return out
}

func (d *DeviceControlResult) evaluate(a Asset, sp controlspec.DeviceControlSpec, claims []domain.EvidenceRecord, now time.Time) {
	slices.SortFunc(claims, func(x, y domain.EvidenceRecord) int { return strings.Compare(x.ID, y.ID) })
	var value string
	issue := domain.ReasonOK
	for _, r := range claims {
		if code := a.recordProblem(r, now); code != domain.ReasonOK {
			if issue == domain.ReasonOK {
				issue = code
			}
			continue
		}
		v := ""
		if r.Boolean != nil {
			v = strconv.FormatBool(*r.Boolean)
		} else {
			v = strconv.FormatUint(uint64(*r.Count), 10)
		}
		d.EvidenceIDs = append(d.EvidenceIDs, r.ID)
		if value != "" && value != v {
			issue = domain.ReasonConflictingEvidence
		}
		value = v
	}
	if issue != domain.ReasonOK || value == "" {
		d.incomplete(issue)
		return
	}
	d.Verification = domain.Verified
	d.Evidence = sp.EvidenceKey + "=" + value
	if value == sp.Want {
		d.Status = domain.ControlPass
		d.ReasonCode = domain.ReasonOK
		d.Reason = "Authorized evidence matches the expected setting."
	} else {
		d.Status = domain.ControlFail
		d.ReasonCode = ""
		d.Reason = "Observed " + d.Evidence + ". Expected " + sp.Want + "."
	}
}

func (d *DeviceControlResult) incomplete(code domain.ReasonCode) {
	d.ReasonCode = code
	switch code {
	case domain.ReasonConflictingEvidence:
		d.Verification = domain.Conflicting
		d.Reason = "Conflicting evidence. Reconcile the asset identity and settings."
	case domain.ReasonStaleEvidence:
		d.Verification = domain.Expired
		d.Reason = "Evidence is outside its validity window. Collect a fresh assessment."
	case domain.ReasonIncomplete:
		d.Verification = domain.Partial
		d.Reason = "The source provided incomplete evidence. Check its read permissions."
	case domain.ReasonAuthorizationRevoked:
		d.Verification = domain.Invalid
		d.Reason = "Device authorization was revoked."
	case domain.ReasonUnauthenticated:
		d.Verification = domain.Unverified
		d.Reason = "Informational claim only. Verify a signed import or use an authorized integration."
	default:
		d.Verification = domain.Invalid
		d.Reason = "Invalid evidence or mismatched scope. Check the authorized asset and source."
	}
}
