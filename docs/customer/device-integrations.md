# Device Integration Support Matrix

LASA assesses network devices only after an administrator records an explicit authorization. Passive discovery never enrolls a neighbor and never contacts a management endpoint.

Every integration is read-only. Unsupported operations return an error. Missing credentials, expired grants, or insufficient evidence leave the device assessment unknown.

| Integration | Supported classes | Interface | Authorization | Current coverage | Not claimed |
| --- | --- | --- | --- | --- | --- |
| Enrolled LASA agent | Linux, Windows, macOS hosts | Local `lasa.report/v1` file | Enrolled host report path and scope | Host identity, completion and assessment presence | Report decode is not signature verification |
| SNMPv3 read-only | Router, firewall, switch, AP, printer, NAS | SNMPv3 authPriv GET | SNMPv3 user and secret from environment variables | Inventory presence and SNMPv3 use | Firmware support, SET, SNMPv1/v2c |
| HTTPS read-only | Router, firewall, switch, NAS, printer | HTTPS GET | Authorized origin, CIDR scope and bearer token | Encrypted management reachability | Full vendor configuration |
| OPNsense | Firewall, router | HTTPS GET `/api/core/firmware/status` | API key and secret | Firmware status field when present | Untested firmware branches |
| MikroTik RouterOS | Router, wireless AP | HTTPS GET `/rest/system/resource` | Read-only RouterOS user | Encrypted REST reachability | Firewall filter evaluation |
| UniFi Network | AP, switch, router | HTTPS GET with API key | Pre-issued API key | Site inventory reachability | Interactive login POST |
| Proxmox VE | Hypervisor | HTTPS GET `/api2/json/version` | Read-only API token | Version endpoint reachability | Guest disk or memory inspection |
| VMware vSphere | Hypervisor | HTTPS GET `/api/appliance/system/version` | Pre-issued session token | Version endpoint reachability | Session-creating POST, guest inspection |
| OpenWrt offline import | Router, AP, firewall | UCI export file | Authorized import path | Wireless encryption class, telnet presence, isolate flag when present | Wireless keys or passwords |
| Structured config import | Router, firewall, switch, NAS, AP | `lasa.device.config/v1` | Matching asset ID | Named boolean settings | Treating import JSON as verified PASS |
| Printer HTTPS | Printer | HTTPS GET management status | Authorized origin and token | Encrypted management reachability | Print jobs, address books, IPP POST |

Private management addresses require an explicit authorized CIDR. Loopback, link-local and cloud metadata destinations remain blocked unless a fixture or administrator grant explicitly allows that exact scope.

Hardware or vendor firmware not listed as tested must be treated as unsupported or unknown rather than fully assessed.
