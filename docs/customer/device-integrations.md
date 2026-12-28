# Device Integration Support Matrix

[Documentation home](../../README.md) · [Network security](network-security.md) · [Fleet operations](fleet-operations.md)

LASA assesses network devices only after an administrator records an explicit authorization. Passive discovery never enrolls a neighbor and never contacts a management endpoint.

Every integration is read-only. Unsupported operations return an error. Missing credentials, expired grants, or insufficient evidence leave the device assessment unknown.

| Integration | Supported classes | Interface | Authorization | Current coverage | Not claimed |
| --- | --- | --- | --- | --- | --- |
| Enrolled LASA agent | Linux, Windows, macOS hosts | Local `lasa.report/v1` file | Enrolled host report path and scope | Host identity, completion and assessment presence | Report decode is not signature verification |
| SNMPv3 read-only | Router, firewall, switch, AP, printer, NAS | SNMPv3 authPriv GET | SNMPv3 user and secret from environment variables | Inventory presence | Firmware support, SET; SNMPv3 success does not prove SNMPv1/v2c is disabled |
| HTTPS read-only | Router, firewall, switch, NAS, printer | HTTPS GET | Authorized origin, CIDR scope and bearer token | API reachability | Full vendor configuration; HTTPS reachability does not prove plaintext management is disabled |
| OPNsense | Firewall, router | HTTPS GET `/api/core/firmware/info`, `/api/syslog/settings/get`, `/api/unbound/settings/get` | API key and secret | Firmware version, remote syslog destinations, Unbound ACL restriction | Vendor support from update status; untested firmware branches; encrypted-only management from HTTPS reachability |
| MikroTik RouterOS | Router, wireless AP | HTTPS GET `/rest/system/resource`, `/rest/ip/service`, `/rest/snmp/community`, `/rest/ip/dns`, `/rest/system/logging/action` | Read-only RouterOS user | Encrypted management services, empty SNMP community list, closed remote DNS, remote logging actions | Firewall filter evaluation; firmware support from a version string |
| UniFi Network | AP, switch, router | HTTPS GET `/proxy/network/integration/v1/sites`, site WiFi broadcasts, networks and devices, or the documented `/v1` equivalents | Pre-issued API key | Site reachability, WPA3 or WPA2-Enterprise wireless security, and guest client plus LAN isolation when those fields are present | Interactive login POST; firmware support from a version string; SSID names, MAC addresses and wireless secrets; encrypted-only management from HTTPS reachability |
| Proxmox VE | Hypervisor | HTTPS GET `/api2/json/version`, `/api2/json/cluster/firewall/options` | Read-only API token | Version inventory and cluster firewall options when readable | Firmware support from a version string; guest disk or memory inspection; encrypted-only management from HTTPS reachability |
| VMware vSphere | Hypervisor | HTTPS GET `/api/appliance/system/version`, `/api/appliance/access/ssh`, `/api/appliance/access/shell`, `/api/appliance/ntp` | Pre-issued session token | Version inventory plus SSH, shell and NTP observations when those endpoints respond | Session-creating POST, guest inspection; firmware support, MFA or management isolation from version or NTP data; encrypted-only management from HTTPS reachability |
| OpenWrt offline import | Router, AP, firewall | UCI export file | Authorized import path | Wireless encryption class, telnet presence, isolate flag when present | Wireless keys or passwords |
| Structured config import | Router, firewall, switch, NAS, AP | `lasa.device.config/v1` | Matching asset ID | Named boolean settings | Treating import JSON as verified PASS |
| Printer HTTPS | Printer | HTTPS GET `/DevMgmt/ProductConfigDyn.xml` or status XML | Authorized origin and token | Legacy protocol flags when present in the management document | Print jobs, address books, IPP POST; encrypted-only management from HTTPS reachability |

Private management addresses require an explicit authorized CIDR. A compatibility flag cannot open unrestricted private-network access. Loopback, link-local and cloud metadata destinations remain blocked unless a fixture or administrator grant explicitly allows that exact scope.

Hardware or vendor firmware not listed as tested must be treated as unsupported or unknown rather than fully assessed.
