// Code data: device-specific and network-infrastructure defensive security controls.
// Strictly separated from native host controls so counts never inflate host rule totals.
package controlspec

// ControlCategory separates original control counts by architectural scope.
type ControlCategory string

const (
	CategoryNativeHost      ControlCategory = "native_host"
	CategoryNetworkInfra    ControlCategory = "network_infrastructure"
	CategoryDeviceSpecific  ControlCategory = "device_specific"
	CategoryCrossAssetTrust ControlCategory = "cross_asset_trust"
)

// DeviceControlSpec defines one evidence-backed defensive control applicable to
// specific network or appliance device classes.
type DeviceControlSpec struct {
	ID          string          `json:"id"`
	Category    ControlCategory `json:"category"`
	DeviceClass string          `json:"device_class"` // router, firewall, network_switch, wireless_ap, printer, nas, hypervisor, iot_device
	Domain      string          `json:"domain"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	EvidenceKey string          `json:"evidence_key"`
	Eval        EvalKind        `json:"eval"`
	Want        string          `json:"want"`
	Remediation string          `json:"remediation"`
	Ref         string          `json:"ref"`
}

// NetworkDeviceControls lists genuine, vendor-neutral defensive controls across
// network infrastructure and appliance classes. Each control evaluates ONLY when
// authorized device API or imported configuration evidence supplies EvidenceKey;
// passive discovery metadata alone yields honest UNKNOWN.
var NetworkDeviceControls = []DeviceControlSpec{
	// Routers & Firewalls
	{"LASA-NET-RTR-0001", CategoryNetworkInfra, "router", "net-firmware", "high", "Router firmware is on a vendor-supported release", "dev.firmware.supported", EvalBool, "true", "Upgrade router firmware to a supported release with current security patches.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-NET-RTR-0002", CategoryNetworkInfra, "router", "net-auth", "critical", "Router administrative interface requires non-default authentication", "dev.admin.default_creds_absent", EvalBool, "true", "Replace any vendor default administrative credentials and require strong auth.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0003", CategoryNetworkInfra, "router", "net-mgmt", "critical", "Router WAN management interface is disabled", "dev.mgmt.wan_exposed", EvalBool, "false", "Disable WAN-facing administrative HTTP/HTTPS/SSH interfaces; restrict to management VLAN or VPN.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-NET-RTR-0004", CategoryNetworkInfra, "router", "net-mgmt", "high", "Router uses encrypted management protocols only (HTTPS/SSH, no HTTP/Telnet)", "dev.mgmt.encrypted_only", EvalBool, "true", "Disable Telnet and plaintext HTTP management; require SSHv2 and TLS 1.2+.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0005", CategoryNetworkInfra, "router", "net-mgmt", "high", "Router disables legacy SNMPv1/v2c read/write communities", "dev.snmp.legacy_disabled", EvalBool, "true", "Disable SNMPv1/v2c and enforce SNMPv3 authPriv if monitoring is required.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0006", CategoryNetworkInfra, "router", "net-segmentation", "high", "Router isolates guest network from internal LAN", "dev.guest.isolated", EvalBool, "true", "Enforce firewall rules blocking guest-to-internal and guest-to-management traffic.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-NET-RTR-0007", CategoryNetworkInfra, "router", "net-logging", "medium", "Router forwards security/admin events to centralized syslog", "dev.logging.remote_enabled", EvalBool, "true", "Configure TLS-protected remote syslog forwarding for admin and firewall events.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0008", CategoryNetworkInfra, "router", "net-backup", "medium", "Router maintains encrypted configuration backup posture", "dev.backup.encrypted_configured", EvalBool, "true", "Enable encrypted scheduled configuration backups with restricted access.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0009", CategoryNetworkInfra, "router", "net-dns", "medium", "Router disables open recursive DNS on untrusted interfaces", "dev.dns.open_resolver_disabled", EvalBool, "true", "Restrict recursive DNS queries to authorized internal subnets.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-NET-RTR-0010", CategoryNetworkInfra, "router", "net-ipv6", "medium", "Router enforces equivalent IPv6 firewall policy", "dev.ipv6.firewall_parity", EvalBool, "true", "Mirror inbound/outbound filtering posture across IPv4 and IPv6.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0011", CategoryNetworkInfra, "router", "net-vpn", "high", "Router VPN enforces modern IKEv2/WireGuard cryptography", "dev.vpn.modern_crypto", EvalBool, "true", "Disable PPTP/L2TP-without-IPsec and weak IKEv1/SHA-1/3DES ciphers.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-RTR-0012", CategoryNetworkInfra, "router", "net-exposure", "high", "Router has no broad unreviewed WAN port-forwarding rules", "dev.nat.unreviewed_port_forwards", EvalEq, "0", "Remove unnecessary port forwards and document approved ingress exceptions.", "https://csrc.nist.gov/pubs/sp/800/207/final"},

	// Dedicated Firewalls
	{"LASA-NET-FW-0001", CategoryNetworkInfra, "firewall", "net-policy", "critical", "Firewall enforces default-deny inbound policy on untrusted zones", "dev.fw.default_deny_inbound", EvalBool, "true", "Set explicit default-deny on WAN/DMZ/untrusted zones.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-NET-FW-0002", CategoryNetworkInfra, "firewall", "net-policy", "high", "Firewall has no overly broad any-to-any allow rules", "dev.fw.any_to_any_allow_count", EvalEq, "0", "Replace any-to-any allow rules with least-privilege source/destination/port policies.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-FW-0003", CategoryNetworkInfra, "firewall", "net-firmware", "high", "Firewall firmware/OS is vendor-supported", "dev.firmware.supported", EvalBool, "true", "Apply supported firewall firmware updates within vendor lifecycle.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-NET-FW-0004", CategoryNetworkInfra, "firewall", "net-mgmt", "critical", "Firewall management plane is isolated from user/guest VLANs", "dev.mgmt.isolated_vlan", EvalBool, "true", "Restrict management access to dedicated admin VLAN with MFA.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-NET-FW-0005", CategoryNetworkInfra, "firewall", "net-auth", "high", "Firewall administrative login requires MFA", "dev.admin.mfa_enabled", EvalBool, "true", "Enable phishing-resistant MFA for firewall administrators.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-FW-0006", CategoryNetworkInfra, "firewall", "net-logging", "medium", "Firewall logs denied and administrative traffic remotely", "dev.logging.remote_enabled", EvalBool, "true", "Forward deny/allow and admin audit logs to protected collector.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-FW-0007", CategoryNetworkInfra, "firewall", "net-policy", "high", "Firewall disables outbound egress on unapproved admin/C2 ports by policy", "dev.fw.egress_filtered", EvalBool, "true", "Restrict outbound traffic to documented ports and destinations.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-NET-FW-0008", CategoryNetworkInfra, "firewall", "net-mgmt", "high", "Firewall uses encrypted management protocols only", "dev.mgmt.encrypted_only", EvalBool, "true", "Disable HTTP/Telnet/SNMPv1-v2c management interfaces.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},

	// Network Switches
	{"LASA-NET-SW-0001", CategoryNetworkInfra, "network_switch", "net-mgmt", "high", "Switch management resides on a dedicated non-default VLAN", "dev.mgmt.isolated_vlan", EvalBool, "true", "Move switch management off VLAN 1 to an isolated management VLAN.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-SW-0002", CategoryNetworkInfra, "network_switch", "net-mgmt", "high", "Switch uses encrypted management only (SSHv2/HTTPS)", "dev.mgmt.encrypted_only", EvalBool, "true", "Disable Telnet and HTTP on switch management interfaces.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-SW-0003", CategoryNetworkInfra, "network_switch", "net-nac", "medium", "Switch enforces 802.1X or port security on access ports", "dev.nac.enabled", EvalBool, "true", "Enable 802.1X/MAB or MAC-limit port security on user-facing ports.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-NET-SW-0004", CategoryNetworkInfra, "network_switch", "net-segmentation", "medium", "Switch disables unused physical access ports", "dev.ports.unused_disabled", EvalBool, "true", "Administratively shut down unused access ports and assign to dead VLAN.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-SW-0005", CategoryNetworkInfra, "network_switch", "net-firmware", "high", "Switch firmware is vendor-supported", "dev.firmware.supported", EvalBool, "true", "Update switch firmware to a vendor-supported security release.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-NET-SW-0006", CategoryNetworkInfra, "network_switch", "net-mgmt", "high", "Switch disables legacy SNMPv1/v2c", "dev.snmp.legacy_disabled", EvalBool, "true", "Migrate monitoring to SNMPv3 authPriv or read-only REST/gNMI.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-SW-0007", CategoryNetworkInfra, "network_switch", "net-logging", "medium", "Switch forwards administrative/link audit events remotely", "dev.logging.remote_enabled", EvalBool, "true", "Enable TLS remote syslog for switch config and port-security events.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},

	// Wireless Access Points
	{"LASA-NET-AP-0001", CategoryNetworkInfra, "wireless_ap", "net-wireless", "critical", "Wireless AP enforces WPA3 or WPA2-Enterprise (no WEP/TKIP/Open corp SSID)", "dev.wifi.strong_security", EvalBool, "true", "Disable WEP/TKIP/open corporate SSIDs; require WPA3-SAE or WPA2/WPA3-Enterprise.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-AP-0002", CategoryNetworkInfra, "wireless_ap", "net-segmentation", "high", "Wireless guest SSID enforces client and LAN isolation", "dev.guest.isolated", EvalBool, "true", "Enable client isolation and block guest VLAN routing to internal/management subnets.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-NET-AP-0003", CategoryNetworkInfra, "wireless_ap", "net-mgmt", "high", "Wireless AP management interface uses encrypted protocols on isolated VLAN", "dev.mgmt.isolated_vlan", EvalBool, "true", "Restrict AP administration to controller/management VLAN over HTTPS/SSH.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-NET-AP-0004", CategoryNetworkInfra, "wireless_ap", "net-firmware", "high", "Wireless AP firmware is vendor-supported", "dev.firmware.supported", EvalBool, "true", "Upgrade AP firmware to a vendor-supported security release.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-NET-AP-0005", CategoryNetworkInfra, "wireless_ap", "net-wireless", "medium", "Wireless AP disables WPS (Wi-Fi Protected Setup)", "dev.wifi.wps_disabled", EvalBool, "true", "Disable WPS PIN and push-button enrollment.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},

	// Printers & Multifunction Devices
	{"LASA-DEV-PRT-0001", CategoryDeviceSpecific, "printer", "dev-firmware", "high", "Printer firmware is vendor-supported and patched", "dev.firmware.supported", EvalBool, "true", "Install vendor-signed printer firmware updates.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-DEV-PRT-0002", CategoryDeviceSpecific, "printer", "dev-auth", "critical", "Printer admin interface does not use default credentials", "dev.admin.default_creds_absent", EvalBool, "true", "Change default admin credentials and restrict web admin access.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-PRT-0003", CategoryDeviceSpecific, "printer", "dev-mgmt", "high", "Printer disables legacy plaintext protocols (Telnet/FTP/HTTP/SNMPv1-v2c)", "dev.printer.legacy_protocols_disabled", EvalBool, "true", "Disable Telnet, FTP, plaintext HTTP, and legacy SNMP; use IPPS/HTTPS.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-DEV-PRT-0004", CategoryDeviceSpecific, "printer", "dev-encryption", "medium", "Printer enforces encrypted printing (IPPS/TLS)", "dev.printer.secure_print_enabled", EvalBool, "true", "Enable IPPS/TLS and authenticated pull-printing where supported.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-PRT-0005", CategoryDeviceSpecific, "printer", "dev-storage", "medium", "Printer internal storage encryption is enabled", "dev.storage.encrypted", EvalBool, "true", "Enable disk/NVM encryption and secure job-erase on MFP storage.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-PRT-0006", CategoryDeviceSpecific, "printer", "dev-segmentation", "medium", "Printer resides in a segmented peripheral VLAN", "dev.segmentation.isolated", EvalBool, "true", "Place printers/MFPs on a dedicated VLAN with tightly scoped print/scan ACLs.", "https://csrc.nist.gov/pubs/sp/800/207/final"},

	// NAS & Storage Appliances
	{"LASA-DEV-NAS-0001", CategoryDeviceSpecific, "nas", "dev-firmware", "high", "NAS OS/firmware is vendor-supported", "dev.firmware.supported", EvalBool, "true", "Keep NAS OS and storage services on a vendor-supported release.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-DEV-NAS-0002", CategoryDeviceSpecific, "nas", "dev-auth", "critical", "NAS administrative accounts enforce MFA", "dev.admin.mfa_enabled", EvalBool, "true", "Require MFA for all NAS administrators and disable default admin account.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-NAS-0003", CategoryDeviceSpecific, "nas", "dev-shares", "critical", "NAS disables guest/anonymous SMB and NFS access", "dev.nas.guest_access_disabled", EvalBool, "true", "Remove guest/anonymous permissions on all SMB and NFS exports.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-DEV-NAS-0004", CategoryDeviceSpecific, "nas", "dev-encryption", "high", "NAS enforces SMB3 encryption and disables SMBv1", "dev.nas.smb3_encrypted", EvalBool, "true", "Disable SMBv1 and require SMB3 signing/encryption for shares.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-NAS-0005", CategoryDeviceSpecific, "nas", "dev-storage", "high", "NAS volume encryption at rest is enabled", "dev.storage.encrypted", EvalBool, "true", "Enable volume/share encryption at rest with managed key escrow.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-NAS-0006", CategoryDeviceSpecific, "nas", "dev-ransomware", "critical", "NAS maintains immutable (WORM) snapshots for critical shares", "dev.nas.immutable_snapshots", EvalBool, "true", "Enable locked/immutable snapshots and offline/air-gapped backup replication.", "https://www.cisa.gov/stopransomware"},
	{"LASA-DEV-NAS-0007", CategoryDeviceSpecific, "nas", "dev-logging", "medium", "NAS enables share-access and admin audit logging", "dev.logging.remote_enabled", EvalBool, "true", "Enable SMB/NFS/admin audit logging forwarded to a protected collector.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-NAS-0008", CategoryDeviceSpecific, "nas", "dev-mgmt", "critical", "NAS management interface is not exposed to the internet or guest VLAN", "dev.mgmt.wan_exposed", EvalBool, "false", "Disable UPnP/WAN exposure of NAS management UI and enforce VPN/admin VLAN.", "https://www.cisa.gov/stopransomware"},

	// Hypervisors & Virtualization Hosts
	{"LASA-DEV-HYP-0001", CategoryDeviceSpecific, "hypervisor", "dev-mgmt", "critical", "Hypervisor management plane is isolated from guest VM networks", "dev.mgmt.isolated_vlan", EvalBool, "true", "Bind hypervisor management NICs/VLANs strictly separate from guest VM traffic.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-DEV-HYP-0002", CategoryDeviceSpecific, "hypervisor", "dev-firmware", "high", "Hypervisor software and host firmware are vendor-supported", "dev.firmware.supported", EvalBool, "true", "Apply hypervisor security patches and CPU microcode updates promptly.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-HYP-0003", CategoryDeviceSpecific, "hypervisor", "dev-auth", "critical", "Hypervisor admin interface enforces MFA and RBAC", "dev.admin.mfa_enabled", EvalBool, "true", "Enforce MFA and least-privilege RBAC for hypervisor management.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
	{"LASA-DEV-HYP-0004", CategoryDeviceSpecific, "hypervisor", "dev-isolation", "high", "Hypervisor disables unnecessary host-guest shared clipboard/folders", "dev.hyp.shared_devices_restricted", EvalBool, "true", "Restrict shared host-guest folders, clipboards, and USB passthrough by policy.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-DEV-HYP-0005", CategoryDeviceSpecific, "hypervisor", "dev-logging", "medium", "Hypervisor forwards audit and VM lifecycle events remotely", "dev.logging.remote_enabled", EvalBool, "true", "Forward hypervisor auth and snapshot/VM lifecycle logs to central syslog.", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},

	// IoT & Unmanaged Appliances
	{"LASA-DEV-IOT-0001", CategoryDeviceSpecific, "iot_device", "dev-segmentation", "high", "IoT device is isolated from corporate/sensitive subnets", "dev.segmentation.isolated", EvalBool, "true", "Place IoT devices in an isolated VLAN blocking access to internal hosts and NAS.", "https://csrc.nist.gov/pubs/sp/800/207/final"},
	{"LASA-DEV-IOT-0002", CategoryDeviceSpecific, "iot_device", "dev-firmware", "high", "IoT device firmware is within vendor security support", "dev.firmware.supported", EvalBool, "true", "Replace EOL IoT hardware or isolate strictly if unsupported.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
	{"LASA-DEV-IOT-0003", CategoryDeviceSpecific, "iot_device", "dev-mgmt", "high", "IoT management interface is not exposed outside management/IoT zone", "dev.mgmt.wan_exposed", EvalBool, "false", "Disable UPnP/WAN exposure and restrict device admin access.", "https://www.cisa.gov/resources-tools/resources/secure-by-design"},
}
