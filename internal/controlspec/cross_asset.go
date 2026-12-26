// Code data: cross-asset trust, segmentation, and exposure defensive controls.
// Strictly separated from single-host controls.
package controlspec

// CrossAssetControlSpec defines a control evaluated across an environment
// topology, connection matrix, and enrolled asset inventory.
type CrossAssetControlSpec struct {
	ID          string          `json:"id"`
	Category    ControlCategory `json:"category"`
	Domain      string          `json:"domain"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Remediation string          `json:"remediation"`
	Ref         string          `json:"ref"`
}

// CrossAssetControls enumerates LASA's cross-machine trust, segmentation, and
// exposure controls evaluated by internal/netsec.
var CrossAssetControls = []CrossAssetControlSpec{
	{"LASA-XNET-SEG-0001", CategoryCrossAssetTrust, "segmentation", "high", "No unmanaged or IoT devices share a sensitive/server network segment", "Detects verified unmanaged/IoT assets residing in the same L2/L3 segment as servers, NAS, or hypervisors.", "Move unmanaged and IoT devices into a dedicated isolated VLAN with explicit deny rules to sensitive zones.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-XNET-SEG-0002", CategoryCrossAssetTrust, "segmentation", "critical", "Management interfaces are not reachable from untrusted or guest segments", "Checks whether router, firewall, switch, NAS, or hypervisor management interfaces appear reachable from guest/untrusted zones.", "Enforce management-plane ACLs restricting admin access solely to an authenticated management VLAN/VPN.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-XNET-SEG-0003", CategoryCrossAssetTrust, "segmentation", "high", "Dual-homed hosts bridging untrusted and sensitive segments are reviewed", "Identifies assets attached to both untrusted/guest and sensitive/internal segments.", "Remove unnecessary secondary interfaces or enforce strict host-based filtering with forwarding disabled.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-XNET-SEG-0004", CategoryCrossAssetTrust, "segmentation", "medium", "Guest networks enforce isolation from internal workloads", "Checks verified policy or topology evidence for guest-to-internal isolation.", "Apply firewall policies blocking guest-to-LAN and guest-to-management traffic.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-XNET-TRUST-0001", CategoryCrossAssetTrust, "cross-host-trust", "high", "Remote administration connections use encrypted, authenticated transports", "Flags observed or configured remote admin connections (SSH/WinRM/RDP/HTTPS) lacking verified encryption or authentication evidence.", "Require SSHv2, WinRM over HTTPS, RDP with NLA, or TLS 1.2+ with per-resource identity verification.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-XNET-TRUST-0002", CategoryCrossAssetTrust, "cross-host-trust", "high", "Shared storage access requires authenticated, encrypted transport", "Flags SMB/NFS connections to NAS or file servers missing verified encryption or allowing guest/anonymous access.", "Enforce SMB3 encryption / Kerberized NFS and remove anonymous share grants.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-XNET-TRUST-0003", CategoryCrossAssetTrust, "cross-host-trust", "medium", "Guest VM to hypervisor management paths are restricted", "Verifies that guest VMs do not have direct unsegmented reachability to their hosting hypervisor management interface.", "Separate guest virtual switches from hypervisor management VLANs.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-XNET-VIS-0001", CategoryCrossAssetTrust, "visibility", "medium", "All discovered neighbor devices are accounted for (enrolled or documented)", "Flags unverified/unknown neighbor devices observed in local or imported inventories without explicit authorization/enrollment.", "Review unknown devices; enroll authorized hosts or isolate unrecognized devices before granting network access.", "https://csrc.nist.gov/pubs/sp/800/115/final"},
	{"LASA-XNET-VIS-0002", CategoryCrossAssetTrust, "visibility", "low", "Cross-host assessment evidence freshness meets policy threshold", "Detects enrolled hosts or network integrations whose latest verified evidence is stale.", "Run scheduled reassessment or inspect integration health for stale assets.", "https://csrc.nist.gov/pubs/sp/800/115/final"},
	{"LASA-XNET-ID-0001", CategoryCrossAssetTrust, "identity-trust", "high", "No duplicate host identities indicate cloned VMs or identity collisions", "Detects distinct assets claiming the same stable host ID or conflicting hardware/boot identity.", "Regenerate machine/host identities for cloned VMs and verify enrollment keys.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-XNET-EXP-0001", CategoryCrossAssetTrust, "exposure", "high", "Unencrypted legacy service connections (Telnet/HTTP/FTP/SMBv1) are absent", "Flags observed/configured cleartext legacy protocol connections across network zones.", "Migrate services to TLS/SSH/SFTP/SMB3 and block legacy ports via firewall policy.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-XNET-RANS-0001", CategoryCrossAssetTrust, "ransomware-resilience", "critical", "Critical hosts have verified immutable/isolated backup target relationships", "Evaluates whether enrolled critical servers/workstations report backup targets with verified immutability rather than only mutable LAN shares.", "Configure immutable/WORM snapshots or offline backup replication for critical assets.", "https://www.cisa.gov/stopransomware"},
}
