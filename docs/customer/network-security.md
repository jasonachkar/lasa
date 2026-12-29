# Network Security Posture, Trust Graph & Cross-Machine Risk

[Documentation home](../../README.md) · [Device integrations](device-integrations.md) · [Fleet operations](fleet-operations.md)

LASA extends single-host assessment with strictly defensive, passive/offline network posture, device capability, connection security, topology/segmentation, hypothetical compromise-impact, and counterfactual simulation.

## Three Separated Operating Modes

1. **Mode A — Local host passive (`lasa scan`, `lasa network discover`, `lasa network posture --report host.json`)**: Default behavior. Zero active network probes. `lasa network discover` reads local interface, neighbor, routing and existing socket tables only, including IPv6 neighbors and routes where the operating system exposes them. Windows discovery also records network-profile categories and whether a local VPN phonebook exists, without collecting profile names, wireless identifiers or credentials. Local `vmnet` and `vmenet` interfaces are classified as virtualization bridges from the interface name only. Discloses explicitly that a single endpoint cannot observe upstream firewall rules, switch VLANs, or uncontacted LAN neighbors. A discovered neighbor is never enrolled or authorized for assessment.
2. **Mode B — Offline environment (`lasa network ... --report host1.json --report host2.json --import topology.json`)**: Correlates separately collected host reports and authorized device/firewall exports without network access. Validates provenance, freshness, schema limits, and identity conflicts (duplicate `host_id`, reused hostnames).
3. **Mode C — Authorized fleet (`lasa fleet ...`)**: Opt-in enrollment with an explicit organizational scope. Enrollment tokens are stored as SHA-256 fingerprints, and host reports also require a bound Ed25519 identity plus a matching signed snapshot manifest. A fingerprint alone does not authenticate a report. Discovery never auto-enrolls neighbors and never scans arbitrary network ranges.

## Passive inventory over time

Run `lasa network discover` for a single observation. To retain observation times across runs, choose a dedicated private directory.

```sh
lasa network discover --history-dir ./private-network-history --format json
```

This command is an example. History is opt-in. Each run keeps up to 30 days of first and last observation times and locally keyed aliases. The file also contains the random key used to derive those aliases. Protect the directory and use a separate directory per observer and network. Output files belong outside the history directory. To forget the history, remove the dedicated directory after closing LASA.

An alias matches an interface and hardware address. It can change when an address is randomized. LASA leaves address-only observations out of cross-run matching because addresses can be reassigned. A missing neighbor appears as stale until it returns or its history expires. None of these events authorizes contact or resolves a finding.

A single gateway, port or vendor hint supports at most a low-confidence inference. Conflicting device types stay unresolved. Overlapping neighbor addresses can prevent attribution of an existing socket to a specific device. An observed socket does not establish who opened it or whether a policy would allow a new connection.

## Evidence and authorization

A saved host report describes what its source reported. A topology import supplies context for review. Neither operation enrolls a device. A source name, a `verified` field, a claimed mitigation or an encrypted connection cannot establish that a control passed.

LASA checks signed evidence against an independently trusted key and an authorization for the exact asset, resource, collector and permitted measurements. It also checks the collection window, expiry, evidence type and integrity. Conflicting, revoked, incomplete and expired evidence leaves the affected decision unknown. Reimporting a JSON export requires fresh verification of the original signed evidence.

### Verify offline measurements

Use `--signed` for a LASA evidence envelope from an authorized collector. Repeat the flag for each device or policy file. Keep independent trust settings in a private directory, separate from inputs and outputs. Verify the publisher's public key fingerprint through a trusted channel before adding it. These example commands use fixture files.

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa keys trust --dir "$HOME\.lasa\network-keys" --public-key collector-public.json
lasa network posture --trust-dir "$HOME\.lasa\network-keys" \
  --signed router-envelope.json --signed policy-envelope.json --format json
```
<!-- lasa:os:macos -->
**macOS**

```sh
lasa keys trust --dir "$HOME/.lasa/network-keys" --public-key collector-public.json
lasa network posture --trust-dir "$HOME/.lasa/network-keys" \
  --signed router-envelope.json --signed policy-envelope.json --format json
```
<!-- lasa:os:linux -->
**Linux**

```sh
lasa keys trust --dir "$HOME/.lasa/network-keys" --public-key collector-public.json
lasa network posture --trust-dir "$HOME/.lasa/network-keys" \
  --signed router-envelope.json --signed policy-envelope.json --format json
```
<!-- lasa:endos -->

Before running the second command, create an owner-only `network-grants.json` in that directory. On Unix use permissions `0700` for the directory and `0600` for the file. This fixture shows the grant structure. Replace the example times, scope, IDs and key fingerprints with the authorized values.

```json
{
  "schema": "lasa.network.grants/v1",
  "devices": [{
    "asset_id": "edge-fixture",
    "class": "router",
    "resource_id": "wan-port",
    "collector_id": "router-reader",
    "scope": "test-site",
    "key_id": "ed25519:replace-with-verified-fingerprint",
    "keys": ["dev.mgmt.wan_exposed"],
    "valid_from": "2026-12-01T00:00:00Z",
    "expires_at": "2027-01-01T00:00:00Z"
  }],
  "topologies": [{
    "scope": "test-site",
    "collector_id": "policy-reader",
    "key_id": "ed25519:replace-with-verified-fingerprint",
    "asset_ids": ["edge-fixture", "guest-fixture"],
    "valid_from": "2026-12-01T00:00:00Z",
    "expires_at": "2027-01-01T00:00:00Z"
  }]
}
```

A device envelope uses payload type `lasa_device_observations`, schema `lasa.device.evidence/v1` and the device ID as its subject. A policy envelope uses `lasa_network_policy`, schema `lasa.network.report/v1` and the scope as its subject. LASA accepts only fresh, high-confidence measurements covered by the grant. Measurements expire at their stated deadline or after 72 hours, whichever comes first. To revoke a grant set `"revoked": true`.

An invalid signature, an expired grant or a duplicate identity stops the import. A signed topology and signed device may refer to the same asset when their scope and class agree. Offline review has no persistent sequence history. Select the latest authorized envelope per device and use fleet intake for replay protection. Plain `--import` remains informational.

## Strict Privacy & Non-Exploitation Boundaries

- Shareable JSON, HTML, SARIF, terminal-file, TUI-export and SecureObs network output redact addresses, interface prefixes, MAC addresses, discovery identifiers derived from those values, internal hostnames, CIDR ranges and raw connection lists by default. Use `--include-topology` only when the destination is authorized to receive that detail.
- Redirected terminal output follows the same privacy rules as a saved report. Summary exports use aliases local to that report. Do not use them to identify a device across scans.
- Detailed exports include only recognized fields and validated addresses. Imported free text and credential fields stay out of the report even with `--include-topology`. Treat detailed exports as private.
- `lasa network discover` remains passive by default. Absence from a later neighbor table is recorded as reduced visibility, not proof that a device left the environment.
- MAC vendor prefixes and hostnames may support a low-confidence classification. They never establish a verified model, identity, or security assessment.
- `lasa network impact` models **hypothetical** defensive blast radius using bounded, cycle-safe graph traversal. It never asserts an asset is compromised and never emits exploit sequences or payloads.
- `lasa network counterfactual` runs strictly in-memory simulations and never modifies hosts, firewalls, or network devices.
- Connection security tracks transport security, endpoint authentication, authorization, isolation, and host posture independently instead of collapsing them into one Boolean.
- `RiskPrioritizationIndex` (0–100) and FIRST EPSS are vulnerability/prioritization signals — **not** host compromise probabilities.

## Original Control Counts (Strictly Separated)

Run `lasa controls summary` to view current counts separated by:

- **Native host controls**: Linux (`935`), Windows (`1,058`), macOS (`762`) — total `2,755`
- **Network infrastructure controls**: `32` (routers, firewalls, switches, wireless APs)
- **Device-specific controls**: `22` (printers/MFPs, NAS/storage, hypervisors, IoT)
- **Cross-asset trust & exposure controls**: `12`

CVE advisory records, repeated resource evaluations, and framework mappings are never counted as additional original rules. `lasa controls summary` also reports declared, implemented, tested and applicable host counts. The tested count includes automated PASS and FAIL evaluation coverage for the v4 catalogs plus registered device and cross-asset evaluation paths; it is not a claim that every older host control has a dedicated pairwise fixture.

Authorized device integrations are listed in [Device integration support matrix](device-integrations.md). A reachable API or imported configuration is not a verified PASS until independent evidence receipts are checked.
