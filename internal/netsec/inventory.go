// Package netsec implements LASA's defensive network security posture, asset
// inventory, device capability assessment, connection security, topology and
// segmentation analysis, hypothetical compromise-impact analysis, and read-only
// counterfactual simulation. Default operations are strictly passive or offline.
package netsec

import (
	"github.com/jasonachkar/lasa/internal/domain"
	"sort"
	"strings"
	"time"
)

// AssetClass enumerates supported host, infrastructure, appliance, and
// unmanaged asset classes.
type AssetClass string

const (
	AssetLinuxWorkstation   AssetClass = "linux_workstation"
	AssetLinuxServer        AssetClass = "linux_server"
	AssetWindowsWorkstation AssetClass = "windows_workstation"
	AssetWindowsServer      AssetClass = "windows_server"
	AssetMacOSWorkstation   AssetClass = "macos_workstation"
	AssetRouter             AssetClass = "router"
	AssetFirewall           AssetClass = "firewall"
	AssetNetworkSwitch      AssetClass = "network_switch"
	AssetWirelessAP         AssetClass = "wireless_ap"
	AssetPrinter            AssetClass = "printer"
	AssetNAS                AssetClass = "nas"
	AssetHypervisor         AssetClass = "hypervisor"
	AssetVirtualMachine     AssetClass = "virtual_machine"
	AssetContainer          AssetClass = "container"
	AssetContainerHost      AssetClass = "container_host"
	AssetKubernetesWorkload AssetClass = "kubernetes_workload"
	AssetMobileDevice       AssetClass = "mobile_device"
	AssetIoTDevice          AssetClass = "iot_device"
	AssetSecurityCamera     AssetClass = "security_camera"
	AssetNetworkStorage     AssetClass = "network_storage"
	AssetCloudResource      AssetClass = "cloud_resource"
	AssetNetworkAppliance   AssetClass = "network_appliance"
	AssetUnmanaged          AssetClass = "unmanaged_device"
)

// AllAssetClasses lists every supported AssetClass in canonical order.
var AllAssetClasses = []AssetClass{
	AssetLinuxWorkstation, AssetLinuxServer, AssetWindowsWorkstation, AssetWindowsServer,
	AssetMacOSWorkstation, AssetRouter, AssetFirewall, AssetNetworkSwitch, AssetWirelessAP,
	AssetPrinter, AssetNAS, AssetHypervisor, AssetVirtualMachine, AssetContainer,
	AssetContainerHost, AssetKubernetesWorkload, AssetMobileDevice, AssetIoTDevice,
	AssetSecurityCamera, AssetNetworkStorage, AssetCloudResource,
	AssetNetworkAppliance, AssetUnmanaged,
}

// ClassificationState records how strongly an asset's type is established.
// MAC vendor prefixes or hostnames alone NEVER establish Verified classification.
type ClassificationState string

const (
	ClassVerified       ClassificationState = "verified"
	ClassHighConfidence ClassificationState = "high_confidence"
	ClassLowConfidence  ClassificationState = "low_confidence"
	ClassInferred       ClassificationState = "inferred" // retained for existing reports; treated as high-confidence inference
	ClassAmbiguous      ClassificationState = "ambiguous"
	ClassConflicting    ClassificationState = "conflicting"
	ClassUnknown        ClassificationState = "unknown"
)

// EnrollmentStatus records explicit administrative authorization state.
type EnrollmentStatus string

const (
	EnrollmentEnrolled   EnrollmentStatus = "enrolled"
	EnrollmentUnverified EnrollmentStatus = "unverified"
	EnrollmentRevoked    EnrollmentStatus = "revoked"
	EnrollmentImported   EnrollmentStatus = "imported"
)

// NetworkInterface captures non-sensitive interface identity and zone attachment.
type NetworkInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"` // IPv4/IPv6
	MAC       string   `json:"mac,omitempty"`
	SegmentID string   `json:"segment_id,omitempty"`
	VLAN      int      `json:"vlan,omitempty"`
	IsVPN     bool     `json:"is_vpn,omitempty"`
	IsNAT     bool     `json:"is_nat,omitempty"`
}

// Asset represents one inventoried machine, device, workload, or unknown neighbor.
type Asset struct {
	fleet               *fleetReceipt
	Evidence            []domain.EvidenceRecord `json:"evidence,omitempty"`
	receipts            map[string]deviceReceipt
	ID                  string              `json:"id"`
	StableHostID        string              `json:"stable_host_id,omitempty"`
	BootID              string              `json:"boot_id,omitempty"`
	Hostname            string              `json:"hostname,omitempty"`
	Class               AssetClass          `json:"class"`
	ClassificationState ClassificationState `json:"classification_state"`
	OSFamily            string              `json:"os_family,omitempty"`
	Vendor              string              `json:"vendor,omitempty"`
	Model               string              `json:"model,omitempty"` // Only populated when verified by authoritative evidence
	SoftwareVersion     string              `json:"software_version,omitempty"`
	Interfaces          []NetworkInterface  `json:"interfaces,omitempty"`
	Segments            []string            `json:"segments,omitempty"`
	ObservedAddresses   []string            `json:"observed_addresses,omitempty"`
	ManagedBy           string              `json:"managed_by,omitempty"`
	HostedBy            string              `json:"hosted_by,omitempty"`
	Owner               string              `json:"owner,omitempty"`
	Criticality         string              `json:"criticality,omitempty"` // critical, high, medium, low
	Enrollment          EnrollmentStatus    `json:"enrollment"`
	AssessmentCapable   bool                `json:"assessment_capable"`
	EvidenceSource      string              `json:"evidence_source"`
	FirstObserved       time.Time           `json:"first_observed,omitempty"`
	LastObserved        time.Time           `json:"last_observed"`
	LastAssessed        time.Time           `json:"last_assessed,omitempty"`
	Stale               bool                `json:"stale,omitempty"`
	Conflicts           []string            `json:"conflicts,omitempty"`
	DeviceEvidence      map[string]string   `json:"device_evidence,omitempty"`
	PostureSummary      *AssetPostureBrief  `json:"posture_summary,omitempty"`
	Tags                []string            `json:"tags,omitempty"`
}

// AssetPostureBrief summarizes host/device assessment outcomes without collapsing
// unknowns into a misleading security percentage.
type AssetPostureBrief struct {
	Verdict           string  `json:"verdict"`
	Passed            int     `json:"passed"`
	Failed            int     `json:"failed"`
	Unknown           int     `json:"unknown"`
	NotApplicable     int     `json:"not_applicable"`
	ConclusivePercent float64 `json:"conclusive_percent"`
	RiskIndex         int     `json:"risk_index"`
}

// IdentityConflict records duplicate host IDs, reused hostnames, or cloned VM indicators.
type IdentityConflict struct {
	Kind     string   `json:"kind"` // duplicate_host_id, reused_hostname, cloned_vm_suspect
	Value    string   `json:"value"`
	AssetIDs []string `json:"asset_ids"`
	Detail   string   `json:"detail"`
}

// InventorySummary provides non-inflated counts across asset classes and enrollment states.
type InventorySummary struct {
	Total            int                         `json:"total"`
	ByClass          map[AssetClass]int          `json:"by_class"`
	ByEnrollment     map[EnrollmentStatus]int    `json:"by_enrollment"`
	ByClassification map[ClassificationState]int `json:"by_classification"`
	StaleCount       int                         `json:"stale_count"`
	ConflictCount    int                         `json:"conflict_count"`
	Conflicts        []IdentityConflict          `json:"conflicts,omitempty"`
	Truncated        bool                        `json:"truncated,omitempty"`
}

// DetectIdentityConflicts flags duplicate stable host IDs (cloned VMs/collisions)
// and reused hostnames across distinct assets without merging unrelated hosts.
func DetectIdentityConflicts(assets []Asset) []IdentityConflict {
	byHostID := map[string][]string{}
	byHostname := map[string][]string{}
	for _, a := range assets {
		if a.StableHostID != "" {
			byHostID[a.StableHostID] = append(byHostID[a.StableHostID], a.ID)
		}
		if hn := strings.ToLower(strings.TrimSpace(a.Hostname)); hn != "" {
			byHostname[hn] = append(byHostname[hn], a.ID)
		}
	}
	var out []IdentityConflict
	for hid, ids := range byHostID {
		if len(ids) > 1 {
			sort.Strings(ids)
			out = append(out, IdentityConflict{
				Kind:     "duplicate_host_id",
				Value:    hid,
				AssetIDs: ids,
				Detail:   "multiple distinct assets share the same stable host_id (possible cloned VM or enrollment identity collision)",
			})
		}
	}
	for hn, ids := range byHostname {
		if len(ids) > 1 {
			sort.Strings(ids)
			out = append(out, IdentityConflict{
				Kind:     "reused_hostname",
				Value:    hn,
				AssetIDs: ids,
				Detail:   "multiple assets share the same hostname; never correlate solely by hostname",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// SummarizeInventory computes deterministic inventory counts, marks stale assets,
// and attaches identity conflict flags.
func SummarizeInventory(assets []Asset, maxAge time.Duration, now time.Time) InventorySummary {
	if maxAge <= 0 {
		maxAge = 72 * time.Hour
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sum := InventorySummary{
		Total:            len(assets),
		ByClass:          map[AssetClass]int{},
		ByEnrollment:     map[EnrollmentStatus]int{},
		ByClassification: map[ClassificationState]int{},
	}
	for i := range assets {
		a := &assets[i]
		// Guard against claiming verified model from MAC OUI or hostname-only inference.
		if a.ClassificationState != ClassVerified && a.EvidenceSource == "passive_neighbor" {
			a.Model = ""
		}
		ref := a.LastAssessed
		if ref.IsZero() {
			ref = a.LastObserved
		}
		if a.Stale || !ref.IsZero() && (ref.After(now) || now.Sub(ref) > maxAge) {
			a.Stale = true
			sum.StaleCount++
		}
		sum.ByClass[a.Class]++
		sum.ByEnrollment[a.Enrollment]++
		sum.ByClassification[a.ClassificationState]++
	}
	sum.Conflicts = DetectIdentityConflicts(assets)
	sum.ConflictCount = len(sum.Conflicts)
	return sum
}

// IsSensitiveSegment returns true for server, storage, hypervisor, or management segments.
func IsSensitiveSegment(seg NetworkSegment) bool {
	z := strings.ToLower(seg.Zone)
	return z == "server" || z == "servers" || z == "management" || z == "mgmt" || z == "admin" || z == "storage" || z == "production" || z == "prod" || seg.Sensitive
}

// MatchesPlatform checks the OS family only. It does not verify the asset identity or host role.
func (class AssetClass) MatchesPlatform(os string) bool {
	switch class {
	case AssetLinuxServer, AssetLinuxWorkstation:
		return os == "linux"
	case AssetWindowsServer, AssetWindowsWorkstation:
		return os == "windows"
	case AssetMacOSWorkstation:
		return os == "darwin"
	}
	return false
}
